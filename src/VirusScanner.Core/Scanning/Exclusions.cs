namespace VirusScanner.Core.Scanning;

public sealed class Exclusions
{
    public sealed record Data(List<string> Paths, List<string> Hashes);

    readonly string _file;
    readonly object _lock = new();
    Data _data;

    public Exclusions(AppPaths p)
    {
        _file = Path.Combine(p.Data, "exclusions.json");
        _data = JsonStore.Load(_file, () => new Data([], []));
    }

    public IReadOnlyList<string> Paths { get { lock (_lock) return _data.Paths.ToList(); } }
    public IReadOnlyList<string> Hashes { get { lock (_lock) return _data.Hashes.ToList(); } }

    static string Norm(string p) => Path.GetFullPath(p).TrimEnd('\\');

    public bool IsExcludedPath(string path)
    {
        var n = Norm(path);
        lock (_lock)
            return _data.Paths.Any(x => n.Equals(x, StringComparison.OrdinalIgnoreCase)
                                     || n.StartsWith(x + "\\", StringComparison.OrdinalIgnoreCase));
    }

    public bool IsExcludedHash(string sha256)
    {
        lock (_lock) return _data.Hashes.Contains(sha256, StringComparer.OrdinalIgnoreCase);
    }

    public void AddPath(string path) => Mutate(d => { var n = Norm(path); if (!d.Paths.Contains(n, StringComparer.OrdinalIgnoreCase)) d.Paths.Add(n); });
    /// <param name="path">As listed in <see cref="Paths"/>. Not normalized again: "C:" would become the current folder on that drive.</param>
    public void RemovePath(string path) => Mutate(d => d.Paths.RemoveAll(x => x.Equals(path, StringComparison.OrdinalIgnoreCase)));
    public void AddHash(string sha256) => Mutate(d => { var h = sha256.ToLowerInvariant(); if (!d.Hashes.Contains(h)) d.Hashes.Add(h); });
    public void RemoveHash(string sha256) => Mutate(d => d.Hashes.RemoveAll(x => x.Equals(sha256, StringComparison.OrdinalIgnoreCase)));

    public void MarkFalsePositive(TargetResult r)
    {
        if (r.Sha256 != null) AddHash(r.Sha256);
    }

    void Mutate(Action<Data> change)
    {
        lock (_lock)
        {
            change(_data);
            JsonStore.Save(_file, _data);
        }
    }
}
