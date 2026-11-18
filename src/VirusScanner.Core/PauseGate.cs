namespace VirusScanner.Core;

public sealed class PauseGate
{
    readonly object _lock = new();
    TaskCompletionSource _open = NewOpen();

    static TaskCompletionSource NewOpen()
    {
        var t = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        t.SetResult();
        return t;
    }

    public bool IsPaused { get { lock (_lock) return !_open.Task.IsCompleted; } }

    public void Pause()
    {
        lock (_lock) if (_open.Task.IsCompleted) _open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    public void Resume()
    {
        lock (_lock) _open.TrySetResult();
    }

    public Task WaitAsync(CancellationToken ct)
    {
        Task t;
        lock (_lock) t = _open.Task;
        return t.IsCompleted ? Task.CompletedTask : t.WaitAsync(ct);
    }
}
