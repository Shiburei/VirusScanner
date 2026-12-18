using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using VirusScanner.Core.Analysis;
using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Scanning;

/// <param name="Processed">Files finished in any way (scanned, hash-only, excluded, unreadable); compare with <paramref name="Counted"/>.</param>
/// <param name="Counted">Files found by the separate counting pass so far; the total once <paramref name="CountDone"/>.</param>
/// <param name="Step">1 = file scan, 2 = outside scanners and VirusTotal side by side; out of <paramref name="Steps"/>.</param>
public sealed record ScanProgress(long Done, long Queued, string? Current, int Threats, string Phase,
    long Processed = 0, long Counted = 0, bool CountDone = false, int Step = 0, int Steps = 0);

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
    /// <summary>Small batches, several at once: one slow archive then holds up only its own batch, not the whole scan.</summary>
    internal int BatchSize { get; init; } = 100;
    const int BatchesAtOnce = 8;
    internal TimeProvider Time { get; init; } = TimeProvider.System;

    public async Task<ScanReport> RunAsync(ScanRequest req, IProgress<ScanProgress> progress, PauseGate pause, CancellationToken ct)
    {
        var started = DateTimeOffset.Now;
        var detections = new ConcurrentBag<Detection>();
        var hashes = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hashOnly = new ConcurrentBag<string>();
        var unreadable = new ConcurrentBag<string>();
        var incomplete = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase); // path -> message
        var engineRuns = new List<EngineRun>();
        long done = 0, queued = 0, skipped = 0, counted = 0;
        bool cancelled = false, countDone = false;
        var outside = systemScanners.Where(s => req.Engines.Contains(s.Name)).ToList();
        int step = 1, steps = outside.Count > 0 || vt != null ? 2 : 1;
        void Report(string phase, string? current = null) =>
            progress.Report(new(Interlocked.Read(ref done), Interlocked.Read(ref queued), current, detections.Select(d => d.Target).Distinct().Count(), phase,
                Interlocked.Read(ref done) + Interlocked.Read(ref skipped) + unreadable.Count, Interlocked.Read(ref counted), Volatile.Read(ref countDone), step, steps));

        IReadOnlyList<PersistenceEntry> persistence = [];
        IReadOnlyList<string> processImages = [];
        var heuristicTargets = new Dictionary<string, (IReadOnlyList<HeuristicHit> Hits, SignatureInfo? Sig)>(StringComparer.OrdinalIgnoreCase);
        var mismatches = new ConcurrentDictionary<string, HeuristicHit>(StringComparer.OrdinalIgnoreCase);
        var failedEngines = new ConcurrentDictionary<string, string>();
        var vtResults = new Dictionary<string, VtResult>(StringComparer.OrdinalIgnoreCase);
        string? vtError = null;
        List<TargetResult> Evaluate()
        {
            var byTarget = detections.GroupBy(d => d.Target, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => (IReadOnlyList<Detection>)g.ToList(), StringComparer.OrdinalIgnoreCase);
            return byTarget.Keys.Concat(heuristicTargets.Keys).Concat(hashOnly).Distinct(StringComparer.OrdinalIgnoreCase).Select(t =>
            {
                var d = byTarget.GetValueOrDefault(t) ?? [];
                var (hits, sig) = heuristicTargets.TryGetValue(t, out var h) ? h : ([], null);
                var vtr = vtResults.GetValueOrDefault(t);
                var (v, reasons) = VerdictEngine.Evaluate(d, vtr, hits, sig);
                return new TargetResult(t, hashes.GetValueOrDefault(t), v, reasons, d, hits, vtr);
            }).ToList();
        }
        // Stops producer and hashers on every exit path (cancel, engine crash), not only on user cancel.
        using var pipelineCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var pct = pipelineCts.Token;

        try
        {
            Report("Başlangıçta çalışanlar ve süreçler toplanıyor");
            persistence = await Task.Run(collectPersistence, ct);
            processImages = await Task.Run(collectProcessImages, ct);

            Report("Tarama motorları başlatılıyor");
            await using (var set = await startFileEngines(req, ct))
            {
                var clean = new CleanCache(p, Time);
                foreach (var m in set.Missing) engineRuns.Add(new(m.Split(' ')[0], EngineStatus.Skipped, [], null, m));
                var extraFiles = processImages.Concat(persistence.Select(x => x.ImagePath).OfType<string>()).ToList();
                var extraDirs = extraQuickDirs?.Invoke() ?? [];
                var targets = ScanTargets.Enumerate(req.Kind, req.CustomRoot, extraFiles, extraDirs, p.Quarantine);

                // The scan queue holds at most 10,000 files, so it cannot tell the total; a separate pass only counts names.
                var counter = Task.Run(() =>
                {
                    try
                    {
                        foreach (var _ in ScanTargets.Enumerate(req.Kind, req.CustomRoot, extraFiles, extraDirs, p.Quarantine, forCounting: true))
                        {
                            pct.ThrowIfCancellationRequested();
                            Interlocked.Increment(ref counted);
                        }
                        Volatile.Write(ref countDone, true);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // no total: the UI stays on "counting"
                }, pct);

                var channel = Channel.CreateBounded<string>(10_000);
                var producer = Task.Run(async () =>
                {
                    try
                    {
                        foreach (var f in targets)
                        {
                            pct.ThrowIfCancellationRequested();
                            await channel.Writer.WriteAsync(f, pct);
                            Interlocked.Increment(ref queued);
                        }
                    }
                    finally { channel.Writer.TryComplete(); }
                }, pct);

                var batch = Channel.CreateBounded<string>(BatchSize * 4);
                var hashers = Enumerable.Range(0, Environment.ProcessorCount).Select(_ => Task.Run(async () =>
                {
                    var head = new byte[16];
                    await foreach (var f in channel.Reader.ReadAllAsync(pct))
                    {
                        await pause.WaitAsync(pct);
                        if (YaraEngine.IsOwnListFile(f)) continue;
                        if (exclusions.IsExcludedPath(f)) { Interlocked.Increment(ref skipped); continue; }
                        try
                        {
                            long len;
                            string sha;
                            int n;
                            using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16))
                            {
                                len = fs.Length;
                                n = await fs.ReadAsync(head, pct);
                                fs.Position = 0;
                                sha = Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(fs, pct)).ToLowerInvariant();
                            }
                            if (exclusions.IsExcludedHash(sha)) { Interlocked.Increment(ref skipped); continue; }
                            hashes[f] = sha;
                            // Cheap checks on every file: an exe disguised as a document is suspicious on its own (spec S21).
                            var (mismatch, why) = FileFacts.ExtensionCheck(f, FileFacts.DetectType(head.AsSpan(0, n)));
                            if (mismatch) mismatches[f] = new HeuristicHit("EXT_MISMATCH", 3, "uzantı uyuşmazlığı: " + why);
                            if (len > HashOnlyAbove) { hashOnly.Add(f); Interlocked.Increment(ref done); continue; }
                            await batch.Writer.WriteAsync(f, pct);
                        }
                        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                        {
                            unreadable.Add($"{f}: {e.Message}");
                        }
                    }
                }, pct)).ToList();
                var hashersDone = Task.WhenAll(hashers).ContinueWith(_ => batch.Writer.TryComplete(), TaskScheduler.Default);

                try
                {
                    await Parallel.ForEachAsync(Batches(batch.Reader, BatchSize, ct), new ParallelOptions { MaxDegreeOfParallelism = BatchesAtOnce, CancellationToken = ct }, async (files, _) =>
                    {
                        await pause.WaitAsync(ct);
                        Report("Dosyalar taranıyor", files[^1]);
                        await ScanBatch(set.Engines, failedEngines, files, detections, unreadable, incomplete, hashes, clean, req.Kind == ScanKind.Quick, ct);
                        Interlocked.Add(ref done, files.Count);
                        Report("Dosyalar taranıyor");
                    });
                    await Task.WhenAll(hashers);
                    await hashersDone;
                    await producer;
                }
                finally
                {
                    pipelineCts.Cancel();
                    try { await Task.WhenAll([.. hashers, producer, counter]); } catch (OperationCanceledException) { }
                    clean.Save(); // also after a cancel, so the next scan continues from here
                }
                foreach (var e in set.Engines)
                    engineRuns.Add(failedEngines.TryGetValue(e.Name, out var err)
                        ? new(e.Name, EngineStatus.Failed, detections.Where(d => d.Engine == e.Name).ToList(), null, err)
                        : new(e.Name, EngineStatus.Ok, detections.Where(d => d.Engine == e.Name).ToList(), null,
                            e.RemembersClean && clean.Hits > 0 ? $"{clean.Hits:N0} dosya son {CleanCache.MaxAge.Days} günde tarandığı için yeniden taranmadı" : null));
            }
            foreach (var (path, hit) in mismatches) heuristicTargets[path] = ([hit], null);

            Report("Başlangıç öğeleri ve süreçler inceleniyor");
            foreach (var (path, hits, sig) in await Task.Run(() => AutostartHeuristics(persistence, processImages), ct))
                heuristicTargets[path] = (heuristicTargets.TryGetValue(path, out var prev) ? [.. prev.Hits.Where(h => hits.All(x => x.Code != h.Code)), .. hits] : hits, sig);

            step = steps;
            var running = outside.Where(s => s.IsAvailable(p)).Select(s => s.Name).Concat(vt is null ? [] : ["VirusTotal"]).ToList();
            void ReportRunning(string? finished = null)
            {
                lock (running)
                {
                    if (finished != null) running.Remove(finished);
                    Report(running.Count > 0 ? "Çalışan araçlar: " + string.Join(", ", running) : "Sonuçlar hazırlanıyor");
                }
            }
            ReportRunning();
            // These tools mostly wait for the disk, the cloud or (VirusTotal) a rate limit, so they run side by side.
            var runs = new EngineRun?[outside.Count];
            try
            {
                await Task.WhenAll([AskVirusTotal(), .. outside.Select((s, i) => Task.Run(async () =>
                {
                    if (!s.IsAvailable(p)) { runs[i] = new(s.Name, EngineStatus.Skipped, [], null, $"{s.Name} bulunamadı"); return; }
                    try { runs[i] = await s.RunAsync(p, req.Kind, ct); }
                    catch (Exception e) when (e is not OperationCanceledException) { runs[i] = new(s.Name, EngineStatus.Failed, [], null, e.Message); }
                    foreach (var d in runs[i]!.Detections) detections.Add(d);
                    ReportRunning(s.Name);
                }, ct))]);
            }
            finally { engineRuns.AddRange(runs.OfType<EngineRun>()); }
            await AskVirusTotal(); // files that only an outside scanner found suspicious

            async Task AskVirusTotal()
            {
                if (vt is null || vtError != null) return;
                var candidates = Evaluate().Where(r => r.Sha256 != null && !vtResults.ContainsKey(r.Path) && (r.Verdict == Verdict.Suspicious || hashOnly.Contains(r.Path)))
                    .OrderByDescending(r => r.Verdict == Verdict.Suspicious).Take(VtLookupMax - vtResults.Count).ToList();
                foreach (var c in candidates)
                {
                    var vr = await vt.LookupAsync(c.Sha256!, ct);
                    // Bad key, quota or no network will not get better within this scan: stop instead of waiting per file.
                    if (vr.Status == VtStatus.Unavailable) { vtError = vr.Error; break; }
                    vtResults[c.Path] = vr;
                }
                ReportRunning("VirusTotal");
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            cancelled = true;
        }

        var results = Evaluate();
        if (vt is null) engineRuns.Add(new("VirusTotal", EngineStatus.Skipped, [], null, "API anahtarı yok"));
        else if (!cancelled || vtResults.Count > 0)
            engineRuns.Add(vtError is null
                ? new("VirusTotal", EngineStatus.Ok, [], null, $"{vtResults.Count} dosya soruldu")
                : new("VirusTotal", EngineStatus.Failed, [], null, $"kullanılamadı: {vtError}"));
        foreach (var big in hashOnly.Where(h => !vtResults.ContainsKey(h)))
            unreadable.Add($"{big}: 200 MB üstü; sadece hash alındı, VirusTotal ile kontrol edilemedi");

        var nonClean = results.Where(r => r.Verdict != Verdict.Clean).OrderByDescending(r => r.Verdict).ToList();
        var scanned = (int)Interlocked.Read(ref done);
        Report(cancelled ? "İptal edildi" : "Bitti");
        return new ScanReport(Guid.NewGuid(), req.Kind, started, DateTimeOffset.Now, nonClean, engineRuns, persistence, [],
            unreadable.Concat(incomplete.Values).OrderBy(x => x).ToList(),
            new ScanStats(scanned, (int)Interlocked.Read(ref skipped), Math.Max(0, scanned - nonClean.Select(r => r.Path).Concat(incomplete.Keys).Distinct(StringComparer.OrdinalIgnoreCase).Count(hashes.ContainsKey))),
            Cancelled: cancelled);
    }

    static async IAsyncEnumerable<List<string>> Batches(ChannelReader<string> files, int size, [EnumeratorCancellation] CancellationToken ct)
    {
        var batch = new List<string>(size);
        await foreach (var f in files.ReadAllAsync(ct))
        {
            ct.ThrowIfCancellationRequested(); // ReadAllAsync does not check the token while items are buffered
            batch.Add(f);
            if (batch.Count >= size) { yield return batch; batch = new(size); }
        }
        if (batch.Count > 0) yield return batch;
    }

    static async Task ScanBatch(IReadOnlyList<IFileEngine> engines, ConcurrentDictionary<string, string> failed, IReadOnlyList<string> files,
        ConcurrentBag<Detection> detections, ConcurrentBag<string> unreadable, ConcurrentDictionary<string, string> incomplete,
        ConcurrentDictionary<string, string> hashes, CleanCache clean, bool skipGaveUp, CancellationToken ct)
    {
        foreach (var e in engines.Where(e => !failed.ContainsKey(e.Name)))
        {
            bool NeedsScan(string f)
            {
                if (!hashes.TryGetValue(f, out var sha)) return true;
                if (skipGaveUp && clean.IsKnownGaveUp(sha)) { incomplete[f] = $"{f}: {e.Name} tam tarayamadı, önceki taramada sınıra takıldı"; return false; }
                return !clean.IsKnownClean(sha);
            }
            var batch = e.RemembersClean ? files.Where(NeedsScan).ToList() : files;
            if (batch.Count == 0) continue;
            try
            {
                var notClean = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
                foreach (var d in await e.ScanFilesAsync(batch, ct, i =>
                         {
                             notClean[i.Path] = 0;
                             incomplete[i.Path] = $"{i.Path}: {e.Name} tam tarayamadı, {i.Reason}";
                             if (i.HitLimit && e.RemembersClean) clean.AddGaveUp(hashes[i.Path]);
                         }))
                {
                    notClean[d.Target] = 0;
                    detections.Add(d);
                }
                if (e.RemembersClean) foreach (var f in batch.Where(f => !notClean.ContainsKey(f))) clean.AddClean(hashes[f]);
            }
            catch (Exception ex) when (ex is not (IOException or UnauthorizedAccessException or OperationCanceledException))
            {
                // Engine itself broke (clamd died, YARA timeout/bad rules): drop it, keep scanning with the others.
                failed.TryAdd(e.Name, ex.Message.Length > 0 ? ex.Message : ex.GetType().Name);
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
