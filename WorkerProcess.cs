using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Apap.ChildSession;

internal static class WorkerProcess
{
    internal static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    internal const int InvalidArgumentsExitCode = 64;
    internal const int ResultWriteFailureExitCode = 70;
    internal const int LowIntegrityExitCode = 71;
    internal const string LowIntegrityMessage =
        "当前启动助手以低完整性运行，不能写回 SYSTEM 任务结果。请将发行压缩包重新解压到普通目录后运行。";
    internal const string LowIntegrityImageMessage =
        "当前启动助手文件带有低完整性标签，SYSTEM 进程可能无法初始化或写回任务结果。请将发行压缩包重新解压到普通目录后运行。";

    private sealed record SecurityContext(bool IsSystem, int IntegrityRid, uint MandatoryPolicy);
    private sealed record DiagnosticResult(bool? IsSystem, int? IntegrityRid, uint? MandatoryPolicy,
        int? ImageIntegrityRid, bool ResultWriteOk, string? Error, string? Message);

    internal static async Task<T> RunElevatedAsync<T>(string exe, string[] arguments, CancellationToken cancellation)
    {
        string directory = Directory.CreateTempSubdirectory("apap-child-").FullName;
        string result = Path.Combine(directory, "result.json");
        try
        {
            var start = new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" };
            foreach (string argument in arguments.Append("--result").Append(result))
                start.ArgumentList.Add(argument);
            using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start elevated worker.");
            await process.WaitForExitAsync(cancellation);
            if (!File.Exists(result))
                throw new InvalidDataException($"Elevated worker exited with code 0x{unchecked((uint)process.ExitCode):X8} without a result. " +
                    (process.ExitCode == LowIntegrityExitCode ? LowIntegrityMessage : "The worker could not publish its result."));
            return JsonSerializer.Deserialize<T>(File.ReadAllText(result), Json)
                ?? throw new InvalidDataException("Elevated worker returned no result.");
        }
        finally
        {
            TryCleanup("Delete elevated worker result", () => File.Delete(result));
            TryCleanup("Delete elevated worker result directory", () => Directory.Delete(directory));
        }
    }

    // Each cleanup is independent. Even a broken warning sink must not replace a launch result or cancellation.
    internal static void TryCleanup(string operation, Action cleanup, Action<string>? warning = null)
    {
        try { cleanup(); }
        catch (Exception ex)
        {
            string message = $"{operation} failed (HRESULT 0x{unchecked((uint)ex.HResult):X8}).";
            try
            {
                if (warning is not null) warning(message);
                else Program.Log("warning", message);
            }
            catch { /* The primary result takes precedence over cleanup diagnostics. */ }
        }
    }

    internal static bool IsLowIntegrity(int? integrityRid) => integrityRid is >= 0 and < 0x2000;

    internal static int ResultWriteExitCode(int? integrityRid) =>
        IsLowIntegrity(integrityRid) ? LowIntegrityExitCode : ResultWriteFailureExitCode;

    internal static string ResultWriteError(Exception error, int? integrityRid) =>
        $"Worker could not write its result (HRESULT 0x{unchecked((uint)error.HResult):X8}). " +
        (IsLowIntegrity(integrityRid) ? LowIntegrityMessage : "Check the result directory permissions.");

    internal static int? TryGetIntegrityRid()
    {
        try { return ReadSecurityContext().IntegrityRid; }
        catch { return null; }
    }

    internal static void EnsureLaunchHostIntegrity(string? executable = null)
    {
        if (IsLowIntegrity(TryGetFileIntegrityRid(executable ?? Environment.ProcessPath)))
            throw new InvalidOperationException(LowIntegrityImageMessage);
    }

    private static int? TryGetFileIntegrityRid(string? executable)
    {
        IntPtr descriptor = IntPtr.Zero;
        try
        {
            if (executable is null) throw new InvalidOperationException("Host executable path unavailable.");
            // Only the mandatory label is requested; this neither reads auditing rules nor changes ACLs.
            uint error = GetNamedSecurityInfoW(executable, 1, 0x10, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, out IntPtr sacl, out descriptor); // SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION
            if (error != 0) throw new Win32Exception((int)error);
            if (sacl == IntPtr.Zero) return 0x2000; // An unlabeled object has the normal medium level.
            int count = (ushort)Marshal.ReadInt16(sacl, 4); // ACL.AceCount
            for (int index = 0; index < count; index++)
            {
                if (!GetAce(sacl, (uint)index, out IntPtr ace)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (Marshal.ReadByte(ace) != 0x11) continue; // SYSTEM_MANDATORY_LABEL_ACE_TYPE
                return IntegrityRid(IntPtr.Add(ace, 8)); // SYSTEM_MANDATORY_LABEL_ACE.SidStart
            }
            return 0x2000;
        }
        catch (Exception ex)
        {
            int code = ex is Win32Exception native ? native.NativeErrorCode : ex.HResult;
            Program.TryWrite(new { type = "event", @event = "log", level = "warning",
                message = $"Could not read the host executable integrity label (code 0x{unchecked((uint)code):X8}); continuing with unknown integrity." });
            return null;
        }
        finally { if (descriptor != IntPtr.Zero) LocalFree(descriptor); }
    }

    private static int IntegrityRid(IntPtr sid)
    {
        int count = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
        if (count == 0) throw new InvalidDataException("The integrity label is invalid.");
        return Marshal.ReadInt32(GetSidSubAuthority(sid, (uint)(count - 1)));
    }

    internal static int Diagnose(string[] args)
    {
        // This entry point never enters control mode, checks the session, or launches another process.
        if (args.Length != 3 || args[1] != "--result" || !Path.IsPathFullyQualified(args[2]))
        {
            Program.TryWrite(new DiagnosticResult(null, null, null, null, false, "invalid_arguments",
                "--diagnose-worker requires --result followed by a new absolute file path."));
            return InvalidArgumentsExitCode;
        }

        SecurityContext? security = null;
        int? imageIntegrity = null;
        bool created = false;
        try
        {
            security = ReadSecurityContext();
            imageIntegrity = TryGetFileIntegrityRid(Environment.ProcessPath);
            var result = new DiagnosticResult(security.IsSystem, security.IntegrityRid, security.MandatoryPolicy,
                imageIntegrity, true, null, IsLowIntegrity(security.IntegrityRid) ? LowIntegrityMessage :
                    IsLowIntegrity(imageIntegrity) ? LowIntegrityImageMessage : null);
            // CreateNew is deliberate: diagnostics must not replace any existing user file.
            using (var stream = new FileStream(args[2], FileMode.CreateNew, FileAccess.Write, FileShare.Read))
            {
                created = true;
                JsonSerializer.Serialize(stream, result, Json);
                stream.Flush();
            }
            return 0;
        }
        catch (Exception ex)
        {
            if (created) TryCleanup("Delete incomplete worker diagnostic", () => File.Delete(args[2]));
            Program.TryWrite(new DiagnosticResult(security?.IsSystem, security?.IntegrityRid, security?.MandatoryPolicy,
                imageIntegrity, false, $"0x{unchecked((uint)ex.HResult):X8}", security is null
                    ? "Could not read the current worker security context."
                    : ResultWriteError(ex, security.IntegrityRid)));
            return ResultWriteExitCode(security?.IntegrityRid);
        }
    }

    private static SecurityContext ReadSecurityContext()
    {
        using var identity = WindowsIdentity.GetCurrent();
        SafeAccessTokenHandle token = identity.AccessToken;
        GetTokenInformationBuffer(token, 25, IntPtr.Zero, 0, out int needed); // TokenIntegrityLevel
        if (needed <= 0) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr buffer = Marshal.AllocHGlobal(needed);
        try
        {
            if (!GetTokenInformationBuffer(token, 25, buffer, needed, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            int rid = IntegrityRid(Marshal.ReadIntPtr(buffer)); // TOKEN_MANDATORY_LABEL.Label.Sid
            if (!GetTokenInformationPolicy(token, 27, out uint policy, sizeof(uint), out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return new(identity.IsSystem, rid, policy);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    internal static int RunPureSelfTests()
    {
        try
        {
            static void Check(bool value, string name)
            {
                if (!value) throw new InvalidOperationException(name);
            }

            Check(!SessionProcessLauncher.TaskHasFinished(3, 0x00041303, false), "New task must not be treated as exited.");
            Check(!SessionProcessLauncher.TaskHasFinished(2, 1, true), "Queued task must remain pending.");
            Check(!SessionProcessLauncher.TaskHasFinished(4, 0, true), "Running task must remain pending.");
            Check(!SessionProcessLauncher.TaskHasFinished(3, 0x00041301, false), "Unstarted snapshot must remain pending.");
            Check(SessionProcessLauncher.TaskHasFinished(3, 1, false), "Early worker failure must be observed.");
            Check(SessionProcessLauncher.TaskHasFinished(3, 0, true), "Exit zero without a result is a protocol failure.");
            Check(SessionProcessLauncher.TaskHasFinished(3, 0x00041303, true), "An abandoned queued task must finish.");
            Check(SessionProcessLauncher.TaskHasFinished(3, unchecked((int)0x80070005), false), "Task start error must be observed.");
            var missing = SessionProcessLauncher.MissingTaskResult(3, LowIntegrityExitCode);
            Check(!missing.Ok && missing.Message.Contains("0x00000047") && missing.Message.Contains(LowIntegrityMessage),
                "Low integrity result failure must retain actionable guidance.");
            Check(ResultWriteExitCode(0x1000) == LowIntegrityExitCode && ResultWriteExitCode(0x2000) == ResultWriteFailureExitCode &&
                ResultWriteExitCode(null) == ResultWriteFailureExitCode, "Integrity classification must not guess unknown values.");
            Check(Program.IsControlMode([]) && Program.IsControlMode(["--parent-pid", "1"]) &&
                !Program.IsControlMode(["--launch-in-sessioN", "1"]) && !Program.IsControlMode(["--diagnose-worker"]),
                "Unknown worker modes must never fall through to control mode.");

            var warnings = new List<string>();
            string PrimaryResult()
            {
                try { return "primary launch failure"; }
                finally
                {
                    TryCleanup("Stop task", () => throw new COMException("sensitive data", unchecked((int)0x8004130B)), warnings.Add);
                    TryCleanup("Delete task", () => throw new IOException("sensitive data"), warnings.Add);
                }
            }
            Check(PrimaryResult() == "primary launch failure" && warnings.Count == 2 &&
                warnings.All(w => !w.Contains("sensitive data")), "Cleanup must preserve the primary result and redact exception messages.");
            var canceled = new OperationCanceledException();
            try
            {
                try { throw canceled; }
                finally { TryCleanup("Stop task", () => throw new IOException(), _ => throw new IOException()); }
            }
            catch (OperationCanceledException ex)
            {
                Check(ReferenceEquals(canceled, ex), "Cleanup must preserve cancellation.");
            }
            using var json = JsonDocument.Parse(JsonSerializer.Serialize(
                new DiagnosticResult(true, 0x4000, 3, 0x2000, true, null, null), Json));
            Check(json.RootElement.EnumerateObject().Count() == 7 &&
                json.RootElement.GetProperty("is_system").GetBoolean() &&
                json.RootElement.GetProperty("integrity_rid").GetInt32() == 0x4000 &&
                json.RootElement.GetProperty("result_write_ok").GetBoolean(), "Diagnostic schema must contain only the declared non-identity fields.");
            Console.WriteLine("WORKER_SELF_TEST_OK");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"WORKER_SELF_TEST_FAILED: {ex.Message}");
            return 1;
        }
    }

    internal static string Quote(string value)
    {
        // Windows argv parsing doubles backslashes before a quote or the closing delimiter.
        var quoted = new System.Text.StringBuilder("\"");
        int slashes = 0;
        foreach (char ch in value)
        {
            if (ch == '\\') { slashes++; continue; }
            quoted.Append('\\', ch == '"' ? slashes * 2 + 1 : slashes);
            quoted.Append(ch);
            slashes = 0;
        }
        return quoted.Append('\\', slashes * 2).Append('"').ToString();
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetNamedSecurityInfoW(string name, int objectType, uint securityInformation,
        IntPtr owner, IntPtr group, IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetAce(IntPtr acl, uint index, out IntPtr ace);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    private static extern bool GetTokenInformationBuffer(SafeAccessTokenHandle token, int field,
        IntPtr buffer, int size, out int needed);
    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    private static extern bool GetTokenInformationPolicy(SafeAccessTokenHandle token, int field,
        out uint policy, int size, out int needed);
    [DllImport("advapi32.dll")]
    private static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
    [DllImport("advapi32.dll")]
    private static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);
}
