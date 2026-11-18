using System.Collections.Concurrent;
using System.Threading.Channels;
using VirusScanner.Core.Analysis;
using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Scanning;

public sealed record ScanProgress(long Done, long Queued, string? Current, int Threats, string Phase);

/// <summary>Engines: "ClamAV", "YARA", "MSRT", "AdwCleaner", "HitmanPro", "KVRT".</summary>
public sealed record ScanRequest(ScanKind Kind, string? CustomRoot, IReadOnlySet<string> Engines);

public sealed class SystemScanner(
    AppPaths p,
    Exclusions exclusions,
    Func<ScanRequest, CancellationToken, Task<FileEngineSet>> startFileEngines,
    IReadOnlyList<ISystemScanner> systemScanners,
    IVtLookup? vt,
    Func<IReadOnlyList<PersistenceEntry>> collectPersistence,
    Func<IReadOnlyList<string>> collectProcessImages,
    Func<IEnumerable<string>>? extraQuickDirs = null)
{
    public const long HashOnlyAbove = 200L * 1024 * 1024;
    public const int VtLookupMax = 20;
    internal int BatchSize { get; init; } = 500;

    public async Task<ScanReport> RunAsync(ScanRequest req, IProgress<ScanProgress> progress, PauseGate pause, CancellationToken ct)
    {
        var started = DateTimeOffset.Now;
        var detections = new ConcurrentBag<Detection>();
        var hashes = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hashOnly = new ConcurrentBag<string>();
        var unreadable = new ConcurrentBag<string>();
        var engineRuns = new List<EngineRun>();
        long done = 0, queued = 0, skipped = 0;
        bool cancelled = false;
        void Report(string phase, string? current = null) =>
            progress.Report(new(Interlocked.Read(ref done), Interlocked.Read(ref queued), current, detections.Select(d => d.Target).Distinct().Count(), phase));

        IReadOnlyList<PersistenceEntry> persistence = [];
        IReadOnlyList<string> processImages = [];
        var heuristicTargets = new Dictionary<string, (IReadOnlyList<HeuristicHit> Hits, SignatureInfo? Sig)>(StringComparer.OrdinalIgnoreCase);

        try
        {
            Report("Başlangıçta çalışanlar ve süreçler toplanıyor");
            persistence = await Task.Run(collectPersistence, ct);
            processImages = await Task.Run(collectProcessImages, ct);

            Report("Tarama motorları başlatılıyor");
            await using (var set = await startFileEngines(req, ct))
            {
                foreach (var m in set.Missing) engineRuns.Add(new(m.Split(' ')[0], EngineStatus.Skipped, [], null, m));
                var extraFiles = processImages.Concat(persistence.Select(x => x.ImagePath).OfType<string>());
                var targets = ScanTargets.Enumerate(req.Kind, req.CustomRoot, extraFiles, extraQuickDirs?.Invoke() ?? [], p.Quarantine);

                var channel = Channel.CreateBounded<string>(10_000);
                var producer = Task.Run(async () =>
                {
                    try
                    {
                        foreach (var f in targets)
                        {
                            ct.ThrowIfCancellationRequested();
                            await channel.Writer.WriteAsync(f, ct);
                            Interlocked.Increment(ref queued);
                        }
                    }
                    finally { channel.Writer.TryComplete(); }
                }, ct);

                var batch = Channel.CreateBounded<string>(BatchSize * 4);
                var hashers = Enumerable.Range(0, Environment.ProcessorCount).Select(_ => Task.Run(async () =>
                {
                    await foreach (var f in channel.Reader.ReadAllAsync(ct))
                    {
                        await pause.WaitAsync(ct);
                        if (exclusions.IsExcludedPath(f)) { Interlocked.Increment(ref skipped); continue; }
                        try
                        {
                            long len;
                            string sha;
                            using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16))
                            {
                                len = fs.Length;
                                sha = Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
                            }
                            if (exclusions.IsExcludedHash(sha)) { Interlocked.Increment(ref skipped); continue; }
                            hashes[f] = sha;
                            if (len > HashOnlyAbove) { hashOnly.Add(f); Interlocked.Increment(ref done); continue; }
                            await batch.Writer.WriteAsync(f, ct);
                        }
                        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                        {
                            unreadable.Add($"{f}: {e.Message}");
                        }
                    }
                }, ct)).ToList();
                var hashersDone = Task.WhenAll(hashers).ContinueWith(_ => batch.Writer.TryComplete(), TaskScheduler.Default);

                var buffer = new List<string>(BatchSize);
                async Task Flush()
                {
                    if (buffer.Count == 0) return;
                    ct.ThrowIfCancellationRequested(); // ReadAllAsync does not check the token while items are buffered
                    await pause.WaitAsync(ct);
                    Report("Dosyalar taranıyor", buffer[^1]);
                    await ScanBatch(set.Engines, buffer.ToList(), detections, unreadable, hashes, ct);
                    Interlocked.Add(ref done, buffer.Count);
                    buffer.Clear();
                    Report("Dosyalar taranıyor");
                }
                await foreach (var f in batch.Reader.ReadAllAsync(ct))
                {
                    buffer.Add(f);
                    if (buffer.Count >= BatchSize) await Flush();
                }
                await Flush();
                await Task.WhenAll(hashers);
                await hashersDone;
                await producer;
                foreach (var e in set.Engines)
                    engineRuns.Add(new(e.Name, EngineStatus.Ok, detections.Where(d => d.Engine == e.Name).ToList(), null, null));
            }

            Report("Başlangıç öğeleri ve süreçler inceleniyor");
            foreach (var (path, hits, sig) in await Task.Run(() => AutostartHeuristics(persistence, processImages), ct))
                heuristicTargets[path] = (hits, sig);

            foreach (var s in systemScanners)
            {
                if (!req.Engines.Contains(s.Name)) continue;
                if (!s.IsAvailable(p)) { engineRuns.Add(new(s.Name, EngineStatus.Skipped, [], null, $"{s.Name} bulunamadı")); continue; }
                Report($"{s.Name} çalışıyor (uzun sürebilir)");
                EngineRun run;
                try { run = await s.RunAsync(p, req.Kind, ct); }
                catch (Exception e) when (e is not OperationCanceledException) { run = new(s.Name, EngineStatus.Failed, [], null, e.Message); }
                engineRuns.Add(run);
                foreach (var d in run.Detections) detections.Add(d);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            cancelled = true;
        }

        // Verdicts
        var byTarget = detections.GroupBy(d => d.Target, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => (IReadOnlyList<Detection>)g.ToList(), StringComparer.OrdinalIgnoreCase);
        var targetsAll = byTarget.Keys.Concat(heuristicTargets.Keys).Concat(hashOnly).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        TargetResult Evaluate(string t, VtResult? vtr)
        {
            var d = byTarget.GetValueOrDefault(t) ?? [];
            var (hits, sig) = heuristicTargets.TryGetValue(t, out var h) ? h : ([], null);
            var (v, reasons) = VerdictEngine.Evaluate(d, vtr, hits, sig);
            return new TargetResult(t, hashes.GetValueOrDefault(t), v, reasons, d, hits, vtr);
        }
        var results = targetsAll.Select(t => Evaluate(t, null)).ToList();

        if (vt != null && !cancelled)
        {
            Report("Şüpheli dosyalar VirusTotal'da soruluyor");
            var candidates = results.Where(r => r.Verdict == Verdict.Suspicious && r.Sha256 != null)
                .Concat(results.Where(r => hashOnly.Contains(r.Path) && r.Sha256 != null))
                .DistinctBy(r => r.Path).Take(VtLookupMax).ToList();
            try
            {
                foreach (var c in candidates)
                {
                    var vr = await vt.LookupAsync(c.Sha256!, ct);
                    results[results.FindIndex(r => r.Path == c.Path)] = Evaluate(c.Path, vr);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { cancelled = true; }
        }

        var nonClean = results.Where(r => r.Verdict != Verdict.Clean).OrderByDescending(r => r.Verdict).ToList();
        var scanned = (int)Interlocked.Read(ref done);
        Report(cancelled ? "İptal edildi" : "Bitti");
        return new ScanReport(Guid.NewGuid(), req.Kind, started, DateTimeOffset.Now, nonClean, engineRuns, persistence, [],
            unreadable.OrderBy(x => x).ToList(),
            new ScanStats(scanned, (int)Interlocked.Read(ref skipped), Math.Max(0, scanned - nonClean.Count(r => hashes.ContainsKey(r.Path)))),
            Cancelled: cancelled);
    }

    static async Task ScanBatch(IReadOnlyList<IFileEngine> engines, List<string> batch, ConcurrentBag<Detection> detections,
        ConcurrentBag<string> unreadable, ConcurrentDictionary<string, string> hashes, CancellationToken ct)
    {
        foreach (var e in engines)
        {
            try
            {
                foreach (var d in await e.ScanFilesAsync(batch, ct)) detections.Add(d);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // One unreadable file fails the whole batch call; retry file by file to isolate it.
                foreach (var f in batch)
                {
                    try { foreach (var d in await e.ScanFilesAsync([f], ct)) detections.Add(d); }
                    catch (Exception ex2) when (ex2 is IOException or UnauthorizedAccessException)
                    {
                        if (hashes.TryRemove(f, out _)) unreadable.Add($"{f}: {ex2.Message}");
                    }
                }
            }
        }
    }

    static List<(string Path, IReadOnlyList<HeuristicHit> Hits, SignatureInfo? Sig)> AutostartHeuristics(
        IReadOnlyList<PersistenceEntry> persistence, IReadOnlyList<string> processImages)
    {
        var res = new List<(string, IReadOnlyList<HeuristicHit>, SignatureInfo?)>();
        var paths = persistence.Select(x => x.ImagePath).OfType<string>().Concat(processImages)
            .Distinct(StringComparer.OrdinalIgnoreCase).Where(File.Exists);
        foreach (var path in paths)
        {
            try
            {
                var facts = FileFacts.Compute(path, extractStrings: false);
                var sig = persistence.FirstOrDefault(x => string.Equals(x.ImagePath, path, StringComparison.OrdinalIgnoreCase))?.Signature
                          ?? (facts.DetectedType == "pe" ? SignatureChecker.Check(path) : null);
                var pe = facts.DetectedType == "pe" ? PeAnalyzer.Analyze(path) : null;
                var hits = Heuristics.ForFile(facts, pe, sig, null).ToList();
                var auto = persistence.Where(x => string.Equals(x.ImagePath, path, StringComparison.OrdinalIgnoreCase))
                    .Select(x => Heuristics.ForAutostart(x with { Signature = sig })).OfType<HeuristicHit>().FirstOrDefault();
                if (auto != null) hits.Add(auto);
                if (hits.Count > 0) res.Add((path, hits, sig));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return res;
    }
}
