namespace VirusScanner.Core.Engines;

public sealed class FileEngineSet(IReadOnlyList<IFileEngine> engines, IReadOnlyList<string> missing) : IAsyncDisposable
{
    public IReadOnlyList<IFileEngine> Engines { get; } = engines;
    /// <summary>Turkish, user-facing reasons for engines that could not start.</summary>
    public IReadOnlyList<string> Missing { get; } = missing;

    /// <summary>False when an engine is missing or clamd has died, so a new start may do better.</summary>
    public bool Usable => Missing.Count == 0 && Engines.OfType<ClamAvEngine>().All(e => e.IsRunning);

    public async ValueTask DisposeAsync()
    {
        foreach (var e in Engines.OfType<IAsyncDisposable>()) await e.DisposeAsync();
    }
}

public static class EngineFactory
{
    public static string CompiledRulesPath(AppPaths p) => Path.Combine(p.Rules, "compiled.yarc");

    /// <summary>Changes when the ClamAV signatures or the YARA rules were updated.</summary>
    public static string Stamp(AppPaths p)
    {
        var db = EngineLocator.ClamAvDir() is { } dir ? new DirectoryInfo(Path.Combine(dir, "database")) : null;
        var signatures = db is { Exists: true } ? db.GetFiles().Select(f => f.LastWriteTimeUtc.Ticks).DefaultIfEmpty().Max() : 0;
        return $"{signatures}|{File.GetLastWriteTimeUtc(CompiledRulesPath(p)).Ticks}";
    }

    /// <summary>Starts ClamAV (clamd) and YARA if available. Caller disposes the set to stop clamd.</summary>
    public static async Task<FileEngineSet> StartFileEnginesAsync(AppPaths p, CancellationToken ct, bool clamAv = true, bool yara = true,
        TimeSpan? clamAvTimeLimit = null)
    {
        var engines = new List<IFileEngine>();
        var missing = new List<string>();
        if (clamAv)
        {
            var dir = EngineLocator.ClamAvDir();
            if (dir is null) missing.Add("ClamAV bulunamadı");
            else
            {
                try { engines.Add(await ClamAvEngine.StartAsync(p, dir, ct, clamAvTimeLimit)); }
                catch (Exception e) when (e is InvalidOperationException or TimeoutException or IOException) { missing.Add("ClamAV başlatılamadı: " + e.Message); }
            }
        }
        if (yara)
        {
            var exe = EngineLocator.YaraExe();
            var rules = CompiledRulesPath(p);
            if (exe is null) missing.Add("YARA bulunamadı");
            else if (!File.Exists(rules)) missing.Add("YARA kuralları henüz indirilmedi (Güncelle'ye bas)");
            else engines.Add(new YaraEngine(exe, rules));
        }
        return new FileEngineSet(engines, missing);
    }
}
