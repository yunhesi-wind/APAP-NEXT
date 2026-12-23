using System.Diagnostics;
using System.Security.Principal;
using Microsoft.Win32;

namespace Apap.ChildSession;

internal sealed class StartupGuard : IDisposable
{
    private const string Backup = @"Software\APAP\StartupGuard";
    private const string Policy = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    private const string Approved = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";
    private static readonly TimeSpan Hold = TimeSpan.FromMinutes(3);
    private readonly System.Threading.Timer _timer;
    private readonly Action<string> _warning;
    private readonly string _lease = Guid.NewGuid().ToString("N");
    private int _disposed;

    public StartupGuard(Action<string> warning, string? userSid = null, string? userStartup = null)
    {
        _warning = warning;
        using var gate = AcquireGate();
        RestoreCore(force: false);
        using (var pending = Registry.LocalMachine.OpenSubKey(Backup))
            if (pending is not null)
                throw new InvalidOperationException("Another APAP host is suppressing startup apps.");

        using var identity = WindowsIdentity.GetCurrent();
        string sid = userSid ?? identity.User!.Value;
        using var process = Process.GetCurrentProcess();
        try
        {
            using var records = Registry.LocalMachine.CreateSubKey(Backup);
            records.SetValue("Lease", _lease);
            records.SetValue("OwnerPid", Environment.ProcessId);
            records.SetValue("OwnerStart", process.StartTime.ToFileTimeUtc(), RegistryValueKind.QWord);
            records.SetValue("Expires", DateTime.UtcNow.Add(Hold).ToFileTimeUtc(), RegistryValueKind.QWord);
            int index = 0;
            Override(records, ref index, sid, Policy, "DisableCurrentUserRun", 1, RegistryValueKind.DWord);
            Override(records, ref index, "", Policy, "DisableLocalMachineRun", 1, RegistryValueKind.DWord);
            SuppressFolder(records, ref index, sid, userStartup ?? Environment.GetFolderPath(Environment.SpecialFolder.Startup));
            SuppressFolder(records, ref index, "", Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
        }
        catch
        {
            RestoreCore(force: true);
            throw;
        }

        _timer = new System.Threading.Timer(_ =>
        {
            try { Dispose(); }
            catch (Exception ex) { _warning($"Startup app restoration failed: {ex.Message}"); }
        }, null, Hold, Timeout.InfiniteTimeSpan);
    }

    public void Dispose()
    {
        using var gate = AcquireGate();
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _timer.Dispose();
        try { RestoreCore(force: true, _lease); }
        catch
        {
            Volatile.Write(ref _disposed, 0);
            throw;
        }
    }

    public static void RestorePending()
    {
        using var gate = AcquireGate();
        RestoreCore(force: false);
    }

    private static void RestoreCore(bool force, string? lease = null)
    {
        using var records = Registry.LocalMachine.OpenSubKey(Backup);
        if (records is null || (lease is not null && !Equals(records.GetValue("Lease"), lease))
            || (!force && OwnerIsActive(records))) return;

        foreach (string entry in records.GetSubKeyNames())
        {
            using var record = records.OpenSubKey(entry)!;
            if (record.GetValue("Ready") is not 1) continue;
            var (root, path) = Target((string)record.GetValue("Sid")!, (string)record.GetValue("Path")!);
            string name = (string)record.GetValue("Name")!;
            using var key = root.OpenSubKey(path, writable: true);
            if (key is null)
            {
                string sid = (string)record.GetValue("Sid")!;
                using var userHive = sid.Length == 0 ? null : Registry.Users.OpenSubKey(sid);
                if (sid.Length != 0 && userHive is null)
                    throw new InvalidOperationException("Startup app restoration is waiting for the original user profile.");
                continue;
            }
            object? current = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            object? applied = record.GetValue("Applied");
            if (current is byte[] bytes && applied is byte[] other
                ? !bytes.AsSpan().SequenceEqual(other)
                : !Equals(current, applied))
                continue;

            if (record.GetValue("Original", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is { } original)
                key.SetValue(name, original, record.GetValueKind("Original"));
            else
                key.DeleteValue(name, throwOnMissingValue: false);
        }
        records.Close();
        Registry.LocalMachine.DeleteSubKeyTree(Backup, throwOnMissingSubKey: false);
    }

    private static bool OwnerIsActive(RegistryKey records)
    {
        if (records.GetValue("Expires") is not long expires || expires <= DateTime.UtcNow.ToFileTimeUtc()
            || records.GetValue("OwnerPid") is not int pid || records.GetValue("OwnerStart") is not long start)
            return false;

        try
        {
            using var process = Process.GetProcessById(pid);
            return !process.HasExited && process.StartTime.ToFileTimeUtc() == start;
        }
        catch (ArgumentException) { return false; }
    }

    private static (RegistryKey Root, string Path) Target(string sid, string path) =>
        sid.Length == 0 ? (Registry.LocalMachine, path) : (Registry.Users, sid + "\\" + path);

    private static void SuppressFolder(RegistryKey records, ref int index, string sid, string directory)
    {
        if (!Directory.Exists(directory)) return;
        var (root, path) = Target(sid, Approved);
        using var key = root.OpenSubKey(path);
        foreach (string file in Directory.EnumerateFiles(directory))
        {
            string name = Path.GetFileName(file);
            if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
            if (key?.GetValue(name) is byte[] { Length: > 0 } state && (state[0] & 1) != 0) continue;
            byte[] disabled = new byte[12];
            disabled[0] = 3;
            BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc()).CopyTo(disabled, 4);
            Override(records, ref index, sid, Approved, name, disabled, RegistryValueKind.Binary);
        }
    }

    private static void Override(RegistryKey records, ref int index, string sid, string path, string name,
        object applied, RegistryValueKind kind)
    {
        var (root, fullPath) = Target(sid, path);
        using var key = root.CreateSubKey(fullPath);
        using var record = records.CreateSubKey((index++).ToString("D6"));
        record.SetValue("Sid", sid);
        record.SetValue("Path", path);
        record.SetValue("Name", name);
        record.SetValue("Applied", applied, kind);
        if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is { } original)
            record.SetValue("Original", original, key.GetValueKind(name));
        record.SetValue("Ready", 1);
        record.Flush();
        key.SetValue(name, applied, kind);
    }

    // The mutex protects the machine-wide journal across interactive sessions.
    private sealed class JournalLock : IDisposable
    {
        private readonly Mutex _mutex = new(false, @"Global\APAP.StartupGuard");
        public JournalLock()
        {
            try
            {
                if (!_mutex.WaitOne(TimeSpan.FromSeconds(5)))
                    throw new TimeoutException("Startup app journal is busy.");
            }
            catch (AbandonedMutexException) { }
            catch { _mutex.Dispose(); throw; }
        }

        public void Dispose()
        {
            _mutex.ReleaseMutex();
            _mutex.Dispose();
        }
    }

    private static JournalLock AcquireGate() => new();
}
