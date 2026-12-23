using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace Apap.ChildSession;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        // File-result workers must not depend on console handles or enter control-mode initialization.
        switch (args.FirstOrDefault())
        {
            case "--diagnose-worker":
                return WorkerProcess.Diagnose(args);
            case "--self-test-worker":
                return WorkerProcess.RunPureSelfTests();
            case "--launch-in-session":
                return RunWorker(args, () => SessionProcessLauncher.LaunchDirectInSession(ParseLaunch(args), waitForDesktop: true),
                    ex => new LaunchResult(false, 0, ex.Message, "workerError", ex.HResult), r => r.Ok);
            case "--launch-task-worker":
                return RunWorker(args, () => SessionProcessLauncher.RunSystemTask(
                    Environment.ProcessPath!, ParseLaunch(args), CancellationToken.None),
                    ex => new LaunchResult(false, 0, ex.Message, "workerError", ex.HResult), r => r.Ok);
            case "--startup-guard-worker":
                return StartupGuardLease.RunWorker(args);
            case "--restore-startup":
                try { StartupGuard.RestorePending(); return 0; }
                catch { return 1; }
            case "--self-test":
                return SelfTest();
        }
        if (!IsControlMode(args))
        {
            TryWrite(new { ok = false, message = "Unknown host mode or invalid control arguments." });
            return WorkerProcess.InvalidArgumentsExitCode;
        }
        var utf8 = new UTF8Encoding(false);
        using var output = TextWriter.Synchronized(new StreamWriter(Console.OpenStandardOutput(), utf8) { AutoFlush = true });
        Console.SetOut(output);
        return RunControlAsync(args).GetAwaiter().GetResult();
    }

    internal static bool IsControlMode(string[] args) =>
        args.Length == 0 || (args.Length == 2 && args[0] == "--parent-pid");

    private static LaunchRequest ParseLaunch(string[] args) => new(uint.Parse(args[1]),
        Option(args, "--exe") ?? throw new ArgumentException("--exe is required."),
        Encoding.UTF8.GetString(Convert.FromBase64String(Option(args, "--args-b64") ?? "")),
        Option(args, "--cwd"), Option(args, "--no-window") is not null, Option(args, "--elevated") is not null);

    private static string? Option(string[] args, string name)
    {
        for (int index = 0; index < args.Length; index++)
        {
            string argument = args[index];
            if (argument is "--no-window" or "--elevated")
            {
                if (argument == name) return "";
                continue;
            }
            if (argument is not ("--parent-pid" or "--exe" or "--args-b64" or "--cwd" or "--result")) continue;
            if (++index == args.Length) throw new ArgumentException($"Missing value for {argument}.");
            if (argument == name) return args[index];
        }
        return null;
    }

    private static int RunWorker<T>(string[] args, Func<T> run, Func<Exception, T> error, Func<T, bool> ok)
    {
        string? temporary = null;
        FileStream? resultStream = null;
        bool created = false;
        try
        {
            string? path = Option(args, "--result");
            if (path is not null)
            {
                temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                // Reserve the result channel before any repair or launch side effect is attempted.
                resultStream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                created = true;
            }

            T result;
            try
            {
                if ((args[0] is "--launch-in-session" or "--launch-task-worker") &&
                    WorkerProcess.IsLowIntegrity(WorkerProcess.TryGetIntegrityRid()))
                    throw new InvalidOperationException(WorkerProcess.LowIntegrityMessage);
                result = run();
            }
            catch (Exception ex) { result = error(ex); }
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(result, WorkerProcess.Json);
            if (resultStream is not null)
            {
                resultStream.Write(json);
                resultStream.Dispose();
                resultStream = null;
                File.Move(temporary!, path!, overwrite: true);
            }
            else Console.WriteLine(Encoding.UTF8.GetString(json));
            return ok(result) ? 0 : 1;
        }
        catch (Exception ex)
        {
            int? integrity = WorkerProcess.TryGetIntegrityRid();
            TryWrite(error(new IOException(WorkerProcess.ResultWriteError(ex, integrity))));
            return WorkerProcess.ResultWriteExitCode(integrity);
        }
        finally
        {
            WorkerProcess.TryCleanup("Close worker result", () => resultStream?.Dispose());
            if (created) WorkerProcess.TryCleanup("Delete temporary worker result", () => File.Delete(temporary!));
        }
    }

    private static int SelfTest()
    {
        try
        {
            const int Tool = 0x80, App = 0x40000, NoActivate = 0x08000000, Other = 0x100;
            nint hidden = RdpHostForm.ComputePreviewExStyle(App | Other, false);
            nint shown = RdpHostForm.ComputePreviewExStyle(hidden, true);
            if (hidden != (Tool | NoActivate | Other) || shown != (App | Other))
                throw new InvalidOperationException("Preview extended styles failed.");
            using var env = JsonDocument.Parse(JsonSerializer.Serialize(EnvironmentService.CheckEnvironment(), WorkerProcess.Json));
            if (env.RootElement.EnumerateObject().Count() != 10 || !env.RootElement.TryGetProperty("is_windows_64bit", out _))
                throw new InvalidOperationException("Environment JSON schema failed.");
            Console.WriteLine("SELF_TEST_OK");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"SELF_TEST_FAILED: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunControlAsync(string[] args)
    {
        using var lifetime = new CancellationTokenSource();
        using var connect = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        var input = new StdioController(lifetime.Token, connect.Token);
        try
        {
            if (Option(args, "--parent-pid") is { } parent)
            {
                if (!int.TryParse(parent, out int pid) || pid <= 0 || pid == Environment.ProcessId)
                    throw new ArgumentException("Invalid --parent-pid.");
                _ = WatchParentAsync(pid, lifetime);
            }

            try { StartupGuard.RestorePending(); }
            catch (Exception ex) { Log("warning", $"Startup app restoration: {ex.Message}"); }

            // Console streams can block synchronously on Windows pipes. Use a background reader
            // so a parent exit still shuts down the host while stdin is open.
            var lines = System.Threading.Channels.Channel.CreateBounded<string>(32);
            var reader = new Thread(() =>
            {
                try
                {
                    using var source = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
                    while (!lifetime.IsCancellationRequested && source.ReadLine() is { } line)
                    {
                        // Cancellation must bypass the queue even while the STA is in CredUI.
                        if (line == "cancel_connect") connect.Cancel();
                        else lines.Writer.WriteAsync(line, lifetime.Token).AsTask().GetAwaiter().GetResult();
                    }
                    connect.Cancel();
                    lines.Writer.TryComplete();
                }
                catch (OperationCanceledException) { lines.Writer.TryComplete(); }
                catch (Exception ex) { lines.Writer.TryComplete(ex); }
            }) { IsBackground = true, Name = "APAP Child Session stdin" };
            reader.Start();

            await foreach (string line in lines.Reader.ReadAllAsync(lifetime.Token))
                if (await input.HandleAsync(line)) break;
            return 0;
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { return 0; }
        catch (Exception ex)
        {
            Log("error", ex.Message);
            return 1;
        }
        finally
        {
            lifetime.Cancel();
            await input.CleanupAsync();
        }
    }

    private static async Task WatchParentAsync(int pid, CancellationTokenSource lifetime)
    {
        try
        {
            using var parent = Process.GetProcessById(pid);
            await parent.WaitForExitAsync(lifetime.Token);
            lifetime.Cancel();
        }
        catch (ArgumentException) { lifetime.Cancel(); }
        catch (OperationCanceledException) { }
    }

    internal static void Log(string level, string message) =>
        Write(new { type = "event", @event = "log", level, message });

    internal static void Write<T>(T value) => Console.WriteLine(JsonSerializer.Serialize(value, WorkerProcess.Json));

    internal static void TryWrite<T>(T value)
    {
        try { Write(value); }
        catch { /* A detached worker may have no usable console; its exit code still reports failure. */ }
    }
}
