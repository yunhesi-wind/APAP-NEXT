namespace Apap.ChildSession;

internal sealed class RdpThread
{
    private readonly TaskCompletionSource<RdpHostForm> _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _finished = new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal RdpThread(Action<RdpHostForm> configure)
    {
        var thread = new Thread(() =>
        {
            try
            {
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException, threadScope: true);
                using var form = new RdpHostForm();
                _ = form.Handle;
                configure(form);
                using var context = new ApplicationContext();
                _ready.TrySetResult(form);
                Application.Run(context);
            }
            catch (Exception ex)
            {
                _ready.TrySetException(ex);
                _finished.TrySetException(ex);
                return;
            }
            _finished.TrySetResult();
        }) { IsBackground = true, Name = "APAP Child Session RDP STA" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
    }

    internal async Task<T> InvokeAsync<T>(Func<RdpHostForm, T> action, CancellationToken cancellation)
    {
        var form = await _ready.Task.WaitAsync(cancellation);
        var completion = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        form.BeginInvoke(() =>
        {
            if (cancellation.IsCancellationRequested)
            {
                completion.TrySetCanceled(cancellation);
                return;
            }
            try { completion.TrySetResult(action(form)); }
            catch (Exception ex) { completion.TrySetException(ex); }
        });
        return await completion.Task.WaitAsync(cancellation);
    }

    internal async Task StopAsync(CancellationToken cancellation)
    {
        if (!_finished.Task.IsCompleted)
            await InvokeAsync(form =>
            {
                try { form.Disconnect(); }
                finally { Application.ExitThread(); }
                return true;
            }, cancellation);
        await _finished.Task.WaitAsync(cancellation);
    }
}
