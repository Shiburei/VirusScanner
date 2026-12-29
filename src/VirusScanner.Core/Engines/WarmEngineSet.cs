namespace VirusScanner.Core.Engines;

/// <summary>
/// Keeps the file engines running for a while after use: loading ClamAV's signatures takes most of the time of a single file analysis.
/// The price is clamd's memory (over 1 GB), so they stop after <paramref name="idle"/>.
/// </summary>
/// <param name="stamp">Changes when signatures or rules were updated; the engines then start again with the new ones.</param>
public sealed class WarmEngineSet(Func<CancellationToken, Task<FileEngineSet>> start, Func<string> stamp, TimeSpan idle, TimeProvider? time = null) : IAsyncDisposable
{
    readonly SemaphoreSlim _lock = new(1, 1);
    FileEngineSet? _set;
    string? _stamp;
    ITimer? _timer;

    public bool IsWarm => _set is { Usable: true } && _stamp == stamp();

    public async Task<T> UseAsync<T>(Func<FileEngineSet, Task<T>> work, CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            _timer?.Dispose();
            if (!IsWarm)
            {
                await StopAsync();
                var now = stamp(); // before the start, so an update during it is noticed next time
                _set = await start(ct);
                _stamp = now;
            }
            return await work(_set!);
        }
        finally
        {
            _timer = (time ?? TimeProvider.System).CreateTimer(_ => _ = DisposeAsync().AsTask(), null, idle, Timeout.InfiniteTimeSpan);
            _lock.Release();
        }
    }

    async Task StopAsync()
    {
        var old = _set;
        _set = null;
        if (old != null) await old.DisposeAsync();
    }

    /// <summary>Stops the engines now; the next use starts them again.</summary>
    public async ValueTask DisposeAsync()
    {
        await _lock.WaitAsync();
        try { await StopAsync(); } finally { _lock.Release(); }
    }
}
