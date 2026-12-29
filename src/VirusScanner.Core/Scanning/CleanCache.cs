using System.Collections.Concurrent;
using System.Globalization;

namespace VirusScanner.Core.Scanning;

/// <summary>
/// Remembers by content hash what a slow engine (<see cref="IFileEngine.RemembersClean"/>) already scanned: files it found clean, and
/// files it gave up on at a limit (those stay listed as incomplete; only a Quick scan, with its short limit, skips them). An entry expires <see cref="MaxAge"/> after that scan, so newer signatures reach every file within a week.
/// shortcut: like exclusions.json the file is user-writable, so malware already running as the user could add itself; YARA still sees every file.
/// </summary>
public sealed class CleanCache
{
    public static readonly TimeSpan MaxAge = TimeSpan.FromDays(7);

    readonly string _file;
    readonly TimeProvider _time;
    readonly ConcurrentDictionary<UInt128, long> _scannedAt = new(); // first 128 bits of SHA-256 -> unix seconds of the scan, negative when it gave up
    readonly Lock _saving = new();
    int _hits;

    public int Hits => _hits;

    public CleanCache(AppPaths p, TimeProvider? time = null)
    {
        _file = Path.Combine(p.Data, "clean.cache");
        _time = time ?? TimeProvider.System;
        try
        {
            if (!File.Exists(_file)) return;
            using var r = new BinaryReader(File.OpenRead(_file));
            for (long n = r.BaseStream.Length / 24; n > 0; n--)
            {
                var key = new UInt128(r.ReadUInt64(), r.ReadUInt64());
                var at = r.ReadInt64();
                if (IsFresh(at)) _scannedAt[key] = at;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // no cache: everything is scanned
    }

    static UInt128 Key(string sha256) => UInt128.Parse(sha256.AsSpan(0, 32), NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    long Now => _time.GetUtcNow().ToUnixTimeSeconds();

    bool IsFresh(long at) => Now - Math.Abs(at) is >= 0 and var age && age < (long)MaxAge.TotalSeconds;

    public bool IsKnownClean(string sha256) => Has(sha256, gaveUp: false);
    public bool IsKnownGaveUp(string sha256) => Has(sha256, gaveUp: true);

    bool Has(string sha256, bool gaveUp)
    {
        if (!_scannedAt.TryGetValue(Key(sha256), out var at) || at < 0 != gaveUp || !IsFresh(at)) return false;
        Interlocked.Increment(ref _hits);
        return true;
    }

    public void AddClean(string sha256) => _scannedAt[Key(sha256)] = Now;
    public void AddGaveUp(string sha256) => _scannedAt[Key(sha256)] = -Now;

    public void Save()
    {
        lock (_saving) try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
            using (var w = new BinaryWriter(File.Create(_file + ".tmp")))
                foreach (var (k, at) in _scannedAt) { w.Write((ulong)(k >> 64)); w.Write((ulong)k); w.Write(at); }
            File.Move(_file + ".tmp", _file, overwrite: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // only costs the next scan its speed-up
    }
}
