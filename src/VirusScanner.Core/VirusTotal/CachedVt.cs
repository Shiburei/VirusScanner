namespace VirusScanner.Core.VirusTotal;

/// <summary>Keeps VirusTotal answers on disk for scans: the free tier allows 4 lookups a minute, and every scan asks about much the same files.</summary>
public sealed class CachedVt(IVtLookup inner, AppPaths p, TimeProvider? time = null) : IVtLookup
{
    public sealed record Entry(DateTimeOffset At, VtResult Result);

    static readonly TimeSpan FoundMaxAge = TimeSpan.FromDays(7), NotFoundMaxAge = TimeSpan.FromDays(1);
    readonly TimeProvider _time = time ?? TimeProvider.System;
    readonly string _file = Path.Combine(p.Data, "vt-cache.json");
    Dictionary<string, Entry>? _entries;

    bool IsFresh(Entry e) => _time.GetUtcNow() - e.At < (e.Result.Status == VtStatus.Found ? FoundMaxAge : NotFoundMaxAge);

    /// <summary>Not thread-safe: a scan asks one file at a time.</summary>
    public async Task<VtResult> LookupAsync(string sha256, CancellationToken ct)
    {
        _entries ??= JsonStore.Load(_file, () => new Dictionary<string, Entry>()).Where(e => IsFresh(e.Value)).ToDictionary();
        if (_entries.TryGetValue(sha256, out var known) && IsFresh(known)) return known.Result;
        var r = await inner.LookupAsync(sha256, ct);
        if (r.Status is VtStatus.Found or VtStatus.NotFound)
        {
            _entries[sha256] = new(_time.GetUtcNow(), r);
            try { JsonStore.Save(_file, _entries); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return r;
    }
}
