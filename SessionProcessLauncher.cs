using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Apap.ChildSession;

internal sealed record LaunchResult(bool Ok, int Pid, string Message, string? Code = null, int? Native = null);

internal sealed record LaunchRequest(uint SessionId, string Exe, string Args, string? Cwd, bool NoWindow, bool Elevated)
{
    public string[] WorkerArguments(string mode)
    {
        var arguments = new List<string>
        {
            mode, SessionId.ToString(), "--exe", Exe, "--args-b64", Convert.ToBase64String(Encoding.UTF8.GetBytes(Args))
        };
        if (Cwd is not null) arguments.AddRange(["--cwd", Cwd]);
        if (NoWindow) arguments.Add("--no-window");
        if (Elevated) arguments.Add("--elevated");
        return arguments.ToArray();
    }
}

internal static class SessionProcessLauncher
{
    private static readonly string[] InteractiveAnchors = ["explorer", "sihost", "ctfmon", "taskhostw"];

    public static bool HasInteractiveDesktop(uint sessionId)
    {
        foreach (string name in InteractiveAnchors)
        {
            foreach (var process in Process.GetProcessesByName(name))
            {
                using (process)
                {
                    try
                    {
                        if ((uint)process.SessionId == sessionId)
                            return true;
                    }
                    catch (InvalidOperationException) { }
                    catch (Win32Exception) { }
                }
            }
        }
        return false;
    }

    public static bool IsUserAccountSid(SecurityIdentifier? sid) =>
        sid is not null &&
        (sid.Value.StartsWith("S-1-5-21-", StringComparison.Ordinal) ||
         sid.Value.StartsWith("S-1-12-1-", StringComparison.Ordinal));

    public static async Task<LaunchResult> LaunchAsync(LaunchRequest request, CancellationToken cancellation)
    {
        request = Normalize(request);
        WorkerProcess.EnsureLaunchHostIntegrity();
        using var self = Process.GetCurrentProcess();
        using var identity = WindowsIdentity.GetCurrent();
        bool canLaunchDirectly = identity.IsSystem || ((uint)self.SessionId == request.SessionId && !request.Elevated);
        if (canLaunchDirectly)
        {
            var direct = LaunchDirectInSession(request, waitForDesktop: identity.IsSystem);
            if (direct.Ok) return direct;
            if (identity.IsSystem) return direct;
        }

        string exe = Environment.ProcessPath!;
        if (EnvironmentService.IsAdministrator())
            return await Task.Run(() => RunSystemTask(exe, request, cancellation), cancellation);
        return await WorkerProcess.RunElevatedAsync<LaunchResult>(
            exe, request.WorkerArguments("--launch-task-worker"), cancellation);
    }

    public static LaunchResult LaunchDirectInSession(LaunchRequest request, bool waitForDesktop = false)
    {
        request = Normalize(request);
        TryEnablePrivilege("SeDebugPrivilege");
        TryEnablePrivilege("SeAssignPrimaryTokenPrivilege");
        TryEnablePrivilege("SeIncreaseQuotaPrivilege");
        TryEnablePrivilege("SeTcbPrivilege");

        using var self = Process.GetCurrentProcess();
        if ((uint)self.SessionId == request.SessionId && !request.Elevated)
        {
            using var process = Process.Start(new ProcessStartInfo(request.Exe, request.Args)
            {
                WorkingDirectory = request.Cwd!,
                UseShellExecute = false,
                CreateNoWindow = request.NoWindow
            }) ?? throw new InvalidOperationException("Process failed to start.");
            return new(true, process.Id, "Process started.");
        }

        var deadline = waitForDesktop ? Stopwatch.StartNew() : null;
        LaunchResult last = new(false, 0, "Could not obtain an interactive token for the target session.", "workerUser");
        while (true)
        {
            if (WTSQueryUserToken(request.SessionId, out var userToken))
            {
                using (userToken)
                {
                    var result = StartWithToken(userToken, request);
                    if (result.Ok) return result;
                    var anchor = StartFromAnchor(request);
                    if (anchor.Ok) return anchor;
                    last = result;
                }
            }
            else
            {
                int wtsError = Marshal.GetLastWin32Error();
                userToken.Dispose();
                var anchor = StartFromAnchor(request);
                if (anchor.Ok) return anchor;
                last = anchor with { Native = anchor.Native ?? wtsError };
            }

            if (deadline is null || deadline.Elapsed >= TimeSpan.FromSeconds(15))
                return last;
            Thread.Sleep(250);
        }
    }

    private static LaunchRequest Normalize(LaunchRequest request)
    {
        if (request.SessionId is 0 or uint.MaxValue)
            throw new ArgumentException("An interactive session ID is required.");
        string exe = Path.GetFullPath(request.Exe);
        string cwd = Path.GetFullPath(string.IsNullOrWhiteSpace(request.Cwd) ? Path.GetDirectoryName(exe)! : request.Cwd);
        if (!File.Exists(exe)) throw new FileNotFoundException("Executable was not found.", exe);
        if (!Directory.Exists(cwd)) throw new DirectoryNotFoundException(cwd);
        return request with { Exe = exe, Cwd = cwd };
    }

    public static LaunchResult RunSystemTask(string currentExe, LaunchRequest request, CancellationToken cancellation)
    {
        request = Normalize(request);
        WorkerProcess.EnsureLaunchHostIntegrity(currentExe);
        using var identity = WindowsIdentity.GetCurrent();
        if (!EnvironmentService.IsAdministrator() && !identity.IsSystem)
            return new(false, 0, "Task registration requires administrator approval.", "taskApproval");

        string directory = Directory.CreateTempSubdirectory("apap-session-task-").FullName;
        string resultFile = Path.Combine(directory, "result.json");
        string name = "APAP-ChildSession-" + Guid.NewGuid().ToString("N");
        dynamic? folder = null;
        dynamic? running = null;
        bool registered = false;
        try
        {
            var serviceType = Type.GetTypeFromProgID("Schedule.Service", throwOnError: true)!;
            dynamic service = Activator.CreateInstance(serviceType)!;
            service.Connect();
            folder = service.GetFolder("\\");
            dynamic definition = service.NewTask(0);
            definition.Principal.UserId = "SYSTEM";
            definition.Principal.LogonType = 5; // TASK_LOGON_SERVICE_ACCOUNT
            definition.Principal.RunLevel = 1;
            definition.Settings.AllowDemandStart = true;
            definition.Settings.DisallowStartIfOnBatteries = false;
            definition.Settings.StopIfGoingOnBatteries = false;
            definition.Settings.ExecutionTimeLimit = "PT45S";
            dynamic action = definition.Actions.Create(0); // TASK_ACTION_EXEC
            action.Path = currentExe;
            action.WorkingDirectory = Path.GetDirectoryName(Path.GetFullPath(currentExe))!;
            action.Arguments = string.Join(" ", request.WorkerArguments("--launch-in-session")
                .Append("--result").Append(resultFile).Select(WorkerProcess.Quote));
            dynamic task = folder.RegisterTaskDefinition(name, definition, 2, "SYSTEM", null, 5, null);
            registered = true;
            DateTime previousRun = (DateTime)task.LastRunTime;
            cancellation.ThrowIfCancellationRequested();
            running = task.Run(null);
            var elapsed = Stopwatch.StartNew();
            bool observedRun = false;
            int state = 0, exitCode = 0x00041303; // SCHED_S_TASK_HAS_NOT_RUN
            LaunchResult? ReadResult() => File.Exists(resultFile)
                ? JsonSerializer.Deserialize<LaunchResult>(File.ReadAllText(resultFile), WorkerProcess.Json)
                    ?? new(false, 0, "Launch worker returned an empty result.")
                : null;
            while (elapsed.Elapsed < TimeSpan.FromSeconds(40))
            {
                cancellation.ThrowIfCancellationRequested();
                if (ReadResult() is { } result) return result;
                // Reacquire the registered task: the running-instance object can be stale after exit.
                dynamic latest = folder.GetTask(name);
                state = (int)latest.State;
                exitCode = (int)latest.LastTaskResult;
                observedRun |= state is 2 or 4 || (DateTime)latest.LastRunTime > previousRun;
                if (TaskHasFinished(state, exitCode, observedRun))
                {
                    // The worker may have published its result between the first read and the state read.
                    return ReadResult() ?? MissingTaskResult(state, exitCode);
                }
                if (cancellation.WaitHandle.WaitOne(100)) cancellation.ThrowIfCancellationRequested();
            }

            return ReadResult() ?? new(false, 0,
                $"The SYSTEM launch task timed out; state={TaskStateName(state)} ({state}), " +
                $"last_task_result=0x{unchecked((uint)exitCode):X8}, result file missing.", "task", exitCode);
        }
        finally
        {
            WorkerProcess.TryCleanup("Stop SYSTEM launch task", () =>
            {
                if (!File.Exists(resultFile) && running is not null) running.Stop();
            });
            WorkerProcess.TryCleanup("Delete SYSTEM launch task", () =>
            {
                if (registered) folder!.DeleteTask(name, 0);
            });
            WorkerProcess.TryCleanup("Delete SYSTEM launch result directory", () =>
            {
                if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
            });
        }
    }

    internal static bool TaskHasFinished(int state, int exitCode, bool observedRun) =>
        state is not (2 or 4) &&
        (observedRun || exitCode is not (0x00041303 or 0x00041301 or 0x00041325));

    internal static LaunchResult MissingTaskResult(int state, int exitCode)
    {
        string detail = exitCode switch
        {
            WorkerProcess.LowIntegrityExitCode => WorkerProcess.LowIntegrityMessage,
            WorkerProcess.ResultWriteFailureExitCode => "The worker could not write its result file; check the result directory permissions.",
            _ => "The worker exited without publishing a result. Run the worker diagnostic to check startup and result-file access."
        };
        return new(false, 0, $"SYSTEM launch task ended; state={TaskStateName(state)} ({state}), " +
            $"last_task_result=0x{unchecked((uint)exitCode):X8}, result file missing. {detail}", "task", exitCode);
    }

    private static string TaskStateName(int state) => state switch
    {
        1 => "Disabled", 2 => "Queued", 3 => "Ready", 4 => "Running", _ => "Unknown"
    };

    private static LaunchResult StartFromAnchor(LaunchRequest request)
    {
        string user = QuerySessionString(request.SessionId, 5);
        string domain = QuerySessionString(request.SessionId, 7);
        if (user.Length == 0) return new(false, 0, "No signed-in user in the target session.", "workerUser");
        SecurityIdentifier sid;
        try { sid = (SecurityIdentifier)new NTAccount(domain.Length == 0 ? user : domain + "\\" + user).Translate(typeof(SecurityIdentifier)); }
        catch (IdentityNotMappedException) { return new(false, 0, "Could not identify the target session user.", "workerUser"); }

        LaunchResult? lastError = null;
        foreach (string name in InteractiveAnchors)
        {
            foreach (var process in Process.GetProcessesByName(name))
            {
                using (process)
                {
                    try
                    {
                        if ((uint)process.SessionId != request.SessionId) continue;
                        using var handle = OpenProcess(0x1000, false, process.Id);
                        if (handle.IsInvalid || !OpenProcessToken(handle, 0x000A, out var token)) continue;
                        using (token)
                        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                            if (identity.User is { } anchorSid && sid.Equals(anchorSid))
                            {
                                var attempt = StartWithToken(token, request);
                                if (attempt.Ok) return attempt;
                                lastError = attempt;
                            }
                    }
                    catch (InvalidOperationException) { /* The anchor may have exited. */ }
                    catch (Win32Exception) { /* The anchor may be inaccessible. */ }
                }
            }
        }
        return lastError ?? new(false, 0, "Could not obtain an interactive token for the target session.", "workerUser");
    }

    internal static long LogonTime(uint session, bool requireDisconnected = false)
    {
        // WTSINFOW.SessionId and LogonTime on Windows x64.
        if (!WTSQuerySessionInformationW(IntPtr.Zero, session, 24, out var value, out var bytes)) return 0;
        try
        {
            if (bytes < 216 || Marshal.ReadInt32(value, 4) != session) return 0;
            if (requireDisconnected && Marshal.ReadInt32(value) != 4) return 0;
            return Marshal.ReadInt64(value, 200);
        }
        finally { WTSFreeMemory(value); }
    }

    private static string QuerySessionString(uint session, int field)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, session, field, out IntPtr value, out _)) return "";
        try { return Marshal.PtrToStringUni(value) ?? ""; }
        finally { WTSFreeMemory(value); }
    }

    private static LaunchResult StartWithToken(SafeAccessTokenHandle source, LaunchRequest request)
    {
        SafeAccessTokenHandle? linked = null;
        try
        {
            var effective = source;
            using var identity = new WindowsIdentity(source.DangerousGetHandle());
            if (identity.IsSystem || !IsUserAccountSid(identity.User))
                return new(false, 0, "The target token must belong to an interactive user.", "workerUser");
            if (request.Elevated && !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                if (!GetTokenInformation(source, 19, out IntPtr value, IntPtr.Size, out _))
                    return new(false, 0, "The target user has no linked administrator token.", "workerAdmin");
                linked = new SafeAccessTokenHandle(value);
                using var elevated = new WindowsIdentity(value);
                if (!new WindowsPrincipal(elevated).IsInRole(WindowsBuiltInRole.Administrator))
                    return new(false, 0, "The target user has no linked administrator token.", "workerAdmin");
                effective = linked;
            }
            if (!DuplicateTokenEx(effective, 0x02000000, IntPtr.Zero, 2, 1, out var primary))
                return LastError("DuplicateTokenEx");
            using (primary)
            {
                if (!CreateEnvironmentBlock(out IntPtr env, primary, false)) return LastError("CreateEnvironmentBlock");
                try
                {
                    var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>(), Desktop = @"winsta0\default" };
                    var command = new StringBuilder(WorkerProcess.Quote(request.Exe));
                    if (request.Args.Length != 0) command.Append(' ').Append(request.Args);
                    uint flags = 0x400u | (request.NoWindow ? 0x08000000u : 0u);
                    if (!CreateProcessAsUserW(primary, request.Exe, command, IntPtr.Zero, IntPtr.Zero,
                        false, flags, env, request.Cwd!, ref startup, out var info))
                        return LastError("CreateProcessAsUserW");
                    CloseHandle(info.Process);
                    CloseHandle(info.Thread);
                    return new(true, info.ProcessId, "Process started in child session.");
                }
                finally { DestroyEnvironmentBlock(env); }
            }
        }
        finally { linked?.Dispose(); }
    }

    private static void TryEnablePrivilege(string privilegeName)
    {
        try
        {
            if (!OpenProcessTokenRaw(GetCurrentProcess(), 0x0028, out IntPtr token)) return;
            try
            {
                if (!LookupPrivilegeValueW(null, privilegeName, out var luid)) return;
                var state = new TokenPrivileges { PrivilegeCount = 1, Luid = luid, Attributes = 0x00000002 };
                AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
            }
            finally { CloseHandle(token); }
        }
        catch { /* Best effort. */ }
    }

    private static LaunchResult LastError(string operation) =>
        new(false, 0, operation, "win32", Marshal.GetLastWin32Error());

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public string? Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
        public ushort Show, ReservedBytes;
        public IntPtr ReservedPointer, Stdin, Stdout, Stderr;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        public IntPtr Process, Thread;
        public int ProcessId, ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", EntryPoint = "OpenProcessToken", SetLastError = true)]
    private static extern bool OpenProcessTokenRaw(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges state,
        uint length, IntPtr previous, IntPtr returnLength);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint session, out SafeAccessTokenHandle token);
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, uint session, int field, out IntPtr value, out uint bytes);
    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr buffer);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int field, out IntPtr value, int size, out int needed);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle token, uint access, IntPtr attributes, int impersonation,
        int type, out SafeAccessTokenHandle primary);
    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr environment, SafeAccessTokenHandle token, bool inherit);
    [DllImport("userenv.dll")]
    private static extern bool DestroyEnvironmentBlock(IntPtr environment);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcessAsUserW(SafeAccessTokenHandle token, string application, StringBuilder command,
        IntPtr processAttributes, IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string cwd,
        ref StartupInfo startup, out ProcessInfo info);
}
