using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;

namespace Apap.ChildSession;

internal sealed record EnvironmentStatus(
    [property: System.Text.Json.Serialization.JsonPropertyName("is_windows_64bit")] bool IsWindows64bit, bool IsSystemSupported, string OsDisplayName, bool IsChildSessionsEnabled,
    bool IsTermServiceRunning, bool IsScheduleServiceRunning, bool IsRdpHardwareGpuEnabled,
    uint? ActiveChildSessionId, bool IsReady, string[] Diagnostics);

internal sealed record RepairResult(bool Ok, string Message);

internal static class EnvironmentService
{
    private const string Policy = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    private const string GpuValue = "bEnumerateHWBeforeSW";

    public static EnvironmentStatus CheckEnvironment()
    {
        using var os = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        using var policy = Registry.LocalMachine.OpenSubKey(Policy);
        var version = Environment.OSVersion.Version;
        string edition = os?.GetValue("EditionID") as string ?? "";
        string name = os?.GetValue("ProductName") as string ?? "Windows";
        if (version.Build >= 22000 && name.StartsWith("Windows 10", StringComparison.Ordinal))
            name = "Windows 11" + name[10..];
        bool x64 = Environment.Is64BitOperatingSystem;
        int? remoteAllowed = SLGetWindowsInformationDWORD(
            "TerminalServices-RemoteConnectionManager-AllowRemoteConnections", out uint allowed) == 0
            ? (int)allowed : null;
        bool supported = Apap.Windows.SessionCompatibility.Evaluate(version,
            System.Runtime.InteropServices.RuntimeInformation.OSArchitecture, edition,
            policy?.GetValue("fDenyTSConnections"), remoteAllowed).Ok;

        var diagnostics = new List<string>();
        bool Check(bool condition, string message)
        {
            if (!condition) diagnostics.Add(message);
            return condition;
        }

        Check(supported, "Windows version, edition, or Remote Desktop policy does not support child sessions.");
        bool enabled = Check(WTSIsChildSessionsEnabled(out bool value) && value, "Windows child sessions are disabled.");
        bool term = Check(IsRunning("TermService"), "Remote Desktop Services (TermService) is not running.");
        bool schedule = Check(IsRunning("Schedule"), "Task Scheduler (Schedule) is not running.");
        bool gpu = Check(policy?.GetValue(GpuValue) is 1, "Remote Desktop hardware GPU policy is not enabled.");
        return new(x64, supported, $"{name} (build {version.Build})", enabled, term, schedule, gpu,
            TryGetChildSessionId(), supported && enabled && term && schedule && gpu, diagnostics.ToArray());
    }

    public static uint? TryGetChildSessionId() =>
        WTSGetChildSessionId(out uint id) && id is > 0 and < uint.MaxValue ? id : null;

    public static bool NoChild() => (WTSGetChildSessionId(out uint id) || Marshal.GetLastWin32Error() == 1168) && id == uint.MaxValue;

    public static bool TryLogoffSession(uint sessionId, bool wait = false) =>
        WTSLogoffSession(IntPtr.Zero, sessionId, wait);

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static bool IsRunning(string name)
    {
        try
        {
            using var service = new ServiceController(name);
            return service.Status == ServiceControllerStatus.Running;
        }
        catch (InvalidOperationException) { return false; }
    }

    [DllImport("slc.dll", CharSet = CharSet.Unicode)]
    private static extern int SLGetWindowsInformationDWORD(string name, out uint value);
    [DllImport("wtsapi32.dll")]
    private static extern bool WTSIsChildSessionsEnabled(out bool enabled);
    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSGetChildSessionId(out uint sessionId);
    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSLogoffSession(IntPtr server, uint sessionId, bool wait);
}
