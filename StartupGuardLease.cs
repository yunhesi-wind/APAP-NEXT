using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json;

namespace Apap.ChildSession;

// Keep the elevated worker alive for the same lifetime as the startup override.
internal sealed class StartupGuardLease
{
    private readonly Func<Task> _restore;

    private StartupGuardLease(Func<Task> restore) => _restore = restore;

    internal Task RestoreAsync() => _restore();

    internal static async Task<StartupGuardLease> BeginAsync(Action<string> warning, CancellationToken cancellation)
    {
        if (EnvironmentService.IsAdministrator())
        {
            var local = new StartupGuard(warning);
            return new(() => { local.Dispose(); return Task.CompletedTask; });
        }

        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User!.Value;
        string startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        string directory = Directory.CreateTempSubdirectory("apap-startup-").FullName;
        Process? process = null;
        try
        {
            var info = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" };
            foreach (string argument in new[] { "--startup-guard-worker", directory, Environment.ProcessId.ToString(), sid, startup })
                info.ArgumentList.Add(argument);
            process = await Task.Run(() => Process.Start(info), cancellation)
                ?? throw new InvalidOperationException("Could not start the elevated startup guard.");
            var lease = new StartupGuardLease(() => StopWorkerAsync(process, directory));
            string ready = Path.Combine(directory, "ready.json");
            while (!File.Exists(ready))
            {
                cancellation.ThrowIfCancellationRequested();
                if (process.HasExited) throw new InvalidOperationException("The elevated startup guard exited before applying the override.");
                await Task.Delay(100, cancellation);
            }
            var result = JsonSerializer.Deserialize<RepairResult>(File.ReadAllText(ready), WorkerProcess.Json);
            if (result is not { Ok: true }) throw new InvalidOperationException(result?.Message ?? "Startup guard returned no result.");
            return lease;
        }
        catch
        {
            if (process is not null)
            {
                try { await StopWorkerAsync(process, directory); }
                catch (Exception ex) { warning($"Elevated startup guard cleanup: {ex.Message}"); }
            }
            else Directory.Delete(directory);
            throw;
        }
    }

    private static async Task StopWorkerAsync(Process process, string directory)
    {
        if (!Directory.Exists(directory)) return;
        if (!process.HasExited)
        {
            File.WriteAllText(Path.Combine(directory, "stop"), "");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await process.WaitForExitAsync(timeout.Token);
        }

        int exit = process.ExitCode;
        process.Dispose();
        foreach (string file in new[] { "ready.json", "ready.tmp", "stop" })
            File.Delete(Path.Combine(directory, file));
        Directory.Delete(directory);
        if (exit != 0) throw new InvalidOperationException("The elevated startup guard reported an error.");
    }

    internal static int RunWorker(string[] args)
    {
        string directory = args[1];
        string ready = Path.Combine(directory, "ready.json");
        void Signal(RepairResult result)
        {
            string temporary = Path.Combine(directory, "ready.tmp");
            File.WriteAllText(temporary, JsonSerializer.Serialize(result, WorkerProcess.Json));
            File.Move(temporary, ready, overwrite: true);
        }

        try
        {
            if (!EnvironmentService.IsAdministrator()) throw new InvalidOperationException("Startup suppression requires administrator approval.");
            using var parent = Process.GetProcessById(int.Parse(args[2]));
            string sid = new SecurityIdentifier(args[3]).Value;
            string startup = args[4];
            if (parent.HasExited || File.Exists(Path.Combine(directory, "stop"))) return 0;

            var elapsed = Stopwatch.StartNew();
            using var guard = new StartupGuard(_ => { }, sid, startup);
            Signal(new(true, "Startup apps temporarily suppressed."));
            string stop = Path.Combine(directory, "stop");
            while (!parent.WaitForExit(100) && !File.Exists(stop) && elapsed.Elapsed < TimeSpan.FromMinutes(3)) { }
            return 0;
        }
        catch (Exception ex)
        {
            Signal(new(false, ex.Message));
            return 1;
        }
    }
}
