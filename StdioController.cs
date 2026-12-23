using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Apap.ChildSession;

internal sealed class StdioController(CancellationToken lifetime, CancellationToken connect)
{
    private sealed record SessionState(string State, uint? SessionId, bool PreviewVisible, bool PreviewReadOnly);
    private readonly SemaphoreSlim _commands = new(1);
    private SessionState _state = new("disconnected", null, false, false);
    private StartupGuardLease? _guard;
    private RdpThread? _rdp;
    private bool _logoffOnExit;
    private long _logonTime;
    private HashSet<uint> _existing = [];
    private bool SameLogon(uint id) => _logonTime > 0 && SessionProcessLauncher.LogonTime(id) == _logonTime;
    private int _width;
    private int _height;

    internal async Task<bool> HandleAsync(string line)
    {
        await _commands.WaitAsync(lifetime);
        JsonElement? id = null;
        try
        {
            using var document = JsonDocument.Parse(line);
            var command = document.RootElement;
            if (command.TryGetProperty("id", out var requestId)) id = requestId.Clone();
            string action = Required(command, "cmd");
            object? data;
            switch (action)
            {
                case "check_env":
                    data = EnvironmentService.CheckEnvironment();
                    break;
                case "connect":
                    data = await ConnectAsync(command);
                    break;
                case "detach_console":
                    if (_state.State != "connected" || _rdp is null || _state.SessionId is not uint original ||
                        original != command.GetProperty("session_id").GetUInt32() || EnvironmentService.TryGetChildSessionId() != original || !SameLogon(original))
                        throw new InvalidOperationException("Child desktop changed.");
                    await _rdp.InvokeAsync(form => { form.Disconnect(); return true; }, lifetime);
                    SetState(new("detached", original, false, false), "Waiting for console restoration.");
                    data = _state;
                    break;
                case "disconnect":
                    data = await DisconnectAsync(Flag(command, "logoff"), "Disconnected.");
                    break;
                case "ensure_scaling":
                    if (_state.State != "connected" || _rdp is null) throw new InvalidOperationException();
                    using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(lifetime))
                    {
                        timeout.CancelAfter(1500);
                        data = await _rdp.InvokeAsync(form => form.EnsureScaling(), timeout.Token);
                    }
                    break;
                case "set_preview":
                    data = await SetPreviewAsync(Flag(command, "visible"), NullableFlag(command, "read_only"));
                    break;
                case "launch":
                    if (_state.State != "connected" || _state.SessionId is not uint target ||
                        target != command.GetProperty("session_id").GetUInt32() || !SameLogon(target))
                        throw new InvalidOperationException("Child desktop changed.");
                    var launch = await SessionProcessLauncher.LaunchAsync(new(
                        command.GetProperty("session_id").GetUInt32(), Required(command, "exe"),
                        String(command, "args") ?? "", String(command, "cwd"), Flag(command, "no_window"),
                        Flag(command, "elevated")), lifetime);
                    if (!launch.Ok) Program.Log("error", $"Launch failed: {launch.Message}");
                    Respond(id, launch.Ok, new { launch.Pid, launch.Code, launch.Native }, launch.Ok ? null : launch.Message);
                    return false;
                case "status":
                    data = new
                    {
                        _state.State, _state.SessionId, _state.PreviewVisible, _state.PreviewReadOnly,
                        width = _width, height = _height, env = EnvironmentService.CheckEnvironment()
                    };
                    break;
                case "shutdown":
                    bool shutdownLogoff = Flag(command, "logoff", _logoffOnExit);
                    _logoffOnExit = shutdownLogoff;
                    await DisconnectAsync(shutdownLogoff, "Host shutting down.");
                    if (_rdp is not null)
                    {
                        using var stopping = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                        await _rdp.StopAsync(stopping.Token);
                        _rdp = null;
                    }
                    Respond(id, true, null);
                    return true;
                default:
                    throw new ArgumentException($"Unknown command '{action}'.");
            }
            Respond(id, true, data);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            string code = ex switch
            {
                OperationCanceledException => "cancelled",
                PlatformNotSupportedException => "unsupported",
                FileNotFoundException => "missing",
                TimeoutException => "timeout",
                _ => "host"
            };
            Respond(id, false, new { code, hresult = ex.HResult }, ex.Message);
            Program.Log("error", ex.Message);
        }
        finally { _commands.Release(); }
        return false;
    }

    private async Task<SessionState> ConnectAsync(JsonElement command)
    {
        WorkerProcess.EnsureLaunchHostIntegrity();
        int width = Dimension(command, "width", 1920);
        int height = Dimension(command, "height", 1080);
        bool preview = Flag(command, "show_preview");
        bool readOnly = Flag(command, "read_only");
        bool logoff = Flag(command, "logoff_on_exit");
        bool suppress = Flag(command, "suppress_startup");
        if (_state.State == "connected")
        {
            if (_width != width || _height != height)
                throw new InvalidOperationException("Disconnect before changing the remote desktop size.");
            await SetPreviewAsync(preview, readOnly);
            _logoffOnExit = logoff;
            return _state;
        }

        if (!EnvironmentService.CheckEnvironment().IsSystemSupported)
            throw new PlatformNotSupportedException("session.system.unsupported");

        _rdp ??= new RdpThread(form =>
        {
            form.Warning += message => Program.Log("warning", message);
            form.Connected += () => ObserveChild(true);
            form.Dropped += message => _ = OnDroppedAsync(message);
            form.PreviewHidden += () => _ = OnPreviewHiddenAsync();
            form.ReadOnlyChanged += ro => _ = OnReadOnlyChangedAsync(ro);
        });
        _width = width;
        _height = height;
        _logoffOnExit = logoff;
        uint? expected = _state.State == "detached" ? _state.SessionId : null;
        if (!expected.HasValue)
            _existing = command.GetProperty("existing_desktops").EnumerateArray().Select(item => item.GetUInt32()).ToHashSet();
        bool credentialsPending = true;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(connect);
        deadline.CancelAfter(TimeSpan.FromSeconds(135));
        SetState(new("connecting", expected, false, false), "Connecting to the Windows child session.");
        try
        {
            Program.Log("info", "stage.credentials");
            var login = await _rdp.InvokeAsync(form => form.EnsureCredentials(), deadline.Token)
                ?? throw new OperationCanceledException("Windows credential prompt was canceled.");
            credentialsPending = false;
            using var rdpDeadline = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
            rdpDeadline.CancelAfter(TimeSpan.FromSeconds(60));
            try
            {
                Program.Log("info", "stage.startup");
                if (suppress && _guard is null)
                    _guard = await StartupGuardLease.BeginAsync(message => Program.Log("warning", message), rdpDeadline.Token);
                if (expected is uint original)
                {
                    if (!SameLogon(original) || (!EnvironmentService.NoChild() && EnvironmentService.TryGetChildSessionId() != original))
                        throw new InvalidOperationException("Child desktop changed.");
                }
                else if (!EnvironmentService.NoChild()) throw new InvalidOperationException("Child desktop busy.");
                Program.Log("info", "stage.rdp");
                await _rdp.InvokeAsync(form => { form.Connect(width, height, preview, login, readOnly); return true; }, rdpDeadline.Token);
                while (true)
                {
                    var (child, loginComplete, failure, visible, actualReadOnly) = await _rdp.InvokeAsync(
                        form => (ObserveChild(form.RdpConnected), form.RdpLoginComplete, form.ConnectionFailure, form.PreviewVisible, form.PreviewReadOnly), rdpDeadline.Token);
                    if (failure is not null) throw new InvalidOperationException(failure);
                    if (child is uint session && SameLogon(session) && (loginComplete || SessionProcessLauncher.HasInteractiveDesktop(session)))
                    {
                        Program.Log("info", "stage.desktop");
                        SetState(new("connected", session, visible, actualReadOnly), "Windows child session connected.");
                        return _state;
                    }
                    await Task.Delay(150, rdpDeadline.Token);
                }
            }
            catch (OperationCanceledException) when (!connect.IsCancellationRequested)
            {
                throw new TimeoutException("The child session did not connect within 60 seconds.");
            }
        }
        catch (Exception ex)
        {
            // A blocked credential STA is background-only; never queue shutdown behind its modal dialog.
            if (credentialsPending && deadline.IsCancellationRequested) _rdp = null;
            try { await DisconnectAsync(lifetime.IsCancellationRequested && logoff, ex.Message); }
            catch (Exception cleanup) { Program.Log("warning", cleanup.Message); }
            if (credentialsPending && deadline.IsCancellationRequested && !connect.IsCancellationRequested)
                throw new TimeoutException("Credential prompt expired.");
            throw;
        }
    }

    private uint? ObserveChild(bool connected)
    {
        if (!connected || _state.State != "connecting" || EnvironmentService.TryGetChildSessionId() is not uint id || id > int.MaxValue) return null;
        if (_existing.Contains(id) || _state.SessionId is uint original && id != original) return null;
        using var self = Process.GetCurrentProcess();
        if (self.SessionId == id) return null;
        if (_logonTime <= 0) _logonTime = SessionProcessLauncher.LogonTime(id);
        SetState(_state with { SessionId = id }, "Waiting for desktop logon.");
        return id;
    }

    private async Task<object> SetPreviewAsync(bool visible, bool? readOnly = null)
    {
        if (_state.State != "connected" || _rdp is null)
        {
            if (visible) throw new InvalidOperationException("Connect the child session before showing its preview.");
            return new { preview_visible = false, preview_read_only = false };
        }

        var (actualVisible, actualReadOnly) = await _rdp.InvokeAsync(
            form => { form.SetPreview(visible, readOnly); return (form.PreviewVisible, form.PreviewReadOnly); }, lifetime);
        string msg = !actualVisible
            ? "Preview hidden."
            : actualReadOnly ? "Preview shown (read-only)." : "Preview shown (interactive).";
        SetState(_state with { PreviewVisible = actualVisible, PreviewReadOnly = actualReadOnly }, msg);
        return new { preview_visible = actualVisible, preview_read_only = actualReadOnly };
    }

    private async Task OnReadOnlyChangedAsync(bool readOnly)
    {
        await _commands.WaitAsync();
        try
        {
            if (_state.State == "connected" && _rdp is not null)
            {
                var (visible, actualReadOnly) = await _rdp.InvokeAsync(
                    form => (form.PreviewVisible, form.PreviewReadOnly), lifetime);
                SetState(_state with { PreviewVisible = visible, PreviewReadOnly = actualReadOnly },
                    actualReadOnly ? "Preview switched to read-only." : "Preview switched to interactive.");
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch (Exception ex) { Program.Log("warning", ex.Message); }
        finally { _commands.Release(); }
    }

    private async Task OnPreviewHiddenAsync()
    {
        await _commands.WaitAsync();
        try
        {
            if (_state.PreviewVisible && _rdp is not null)
            {
                bool visible = await _rdp.InvokeAsync(form => form.PreviewVisible, lifetime);
                if (!visible) SetState(_state with { PreviewVisible = false }, "Preview hidden.");
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch (Exception ex) { Program.Log("warning", ex.Message); }
        finally { _commands.Release(); }
    }

    private async Task OnDroppedAsync(string message)
    {
        await _commands.WaitAsync();
        try
        {
            if (_state.State == "connected" && _rdp is not null &&
                await _rdp.InvokeAsync(form => form.ConnectionFailure == message, lifetime))
                await DisconnectAsync(false, message);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch (Exception ex) { Program.Log("warning", ex.Message); }
        finally { _commands.Release(); }
    }

    private async Task<SessionState> DisconnectAsync(bool logoff, string message)
    {

        var errors = new List<string>();
        try
        {
            if (_guard is not null) await _guard.RestoreAsync();
            _guard = null;
        }
        catch (Exception ex) { errors.Add($"Startup restoration: {ex.Message}"); }

        if (_rdp is not null && _state.State != "disconnected")
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await _rdp.InvokeAsync(form => { ObserveChild(form.RdpConnected); form.Disconnect(); return true; }, timeout.Token);
            }
            catch (Exception ex) { errors.Add($"RDP disconnect: {ex.Message}"); }
        }

        uint? session = _state.SessionId ?? _lastSession;
        if (logoff && session is uint id && _logonTime > 0)
        {
            // A disconnected desktop can outlive its active slot and the parent process.
            // With an empty slot, require both the original logon and WTSDisconnected.
            var elapsed = Stopwatch.StartNew();
            bool sent = false;
            while (SameLogon(id) && elapsed.Elapsed < TimeSpan.FromSeconds(10))
            {
                if (!sent && (EnvironmentService.TryGetChildSessionId() == id && SameLogon(id) ||
                    EnvironmentService.NoChild() && SessionProcessLauncher.LogonTime(id, requireDisconnected: true) == _logonTime))
                {
                    sent = EnvironmentService.TryLogoffSession(id);
                    if (!sent)
                    {
                        errors.Add($"Child session logoff failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}");
                        break;
                    }
                }
                await Task.Delay(100);
            }
            if (SameLogon(id)) errors.Add("Child session logoff has not completed.");
        }
        if (session.HasValue && (!logoff || errors.Count != 0))
            _lastSession = session;
        else if (logoff && errors.Count == 0)
            _lastSession = null;
        SetState(new("disconnected", null, false, false), message);
        if (errors.Count != 0) throw new InvalidOperationException(string.Join(" ", errors));
        return _state;
    }

    private uint? _lastSession;

    internal async Task CleanupAsync()
    {
        try { await DisconnectAsync(_logoffOnExit, "Host stopped."); }
        catch (Exception ex) { Program.Log("warning", ex.Message); }
        if (_rdp is null) return;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            await _rdp.StopAsync(timeout.Token);
        }
        catch (Exception ex) { Program.Log("warning", $"RDP thread cleanup: {ex.Message}"); }
    }

    private void SetState(SessionState state, string message)
    {
        if (state == _state) return;
        _state = state;
        Program.Write(new { type = "event", @event = "state_changed", state.State, state.SessionId, state.PreviewVisible, state.PreviewReadOnly, message });
    }

    private static void Respond(JsonElement? id, bool ok, object? data, string? message = null)
    {
        if (message is not null) Program.Write(new { type = "response", id, ok, data, message });
        else if (data is not null) Program.Write(new { type = "response", id, ok, data });
        else Program.Write(new { type = "response", id, ok });
    }

    private static bool Flag(JsonElement command, string name, bool fallback = false) =>
        command.TryGetProperty(name, out var value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? value.GetBoolean()
            : fallback;

    private static bool? NullableFlag(JsonElement command, string name) =>
        command.TryGetProperty(name, out var value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? value.GetBoolean()
            : null;

    private static string? String(JsonElement command, string name) =>
        command.TryGetProperty(name, out var value) ? value.GetString() : null;

    private static string Required(JsonElement command, string name) =>
        String(command, name) is { Length: > 0 } value ? value : throw new ArgumentException($"'{name}' is required.");

    private static int Dimension(JsonElement command, string name, int fallback)
    {
        int value = command.TryGetProperty(name, out var property) ? property.GetInt32() : fallback;
        if (value is < 200 or > 8192) throw new ArgumentOutOfRangeException(name);
        return value;
    }
}
