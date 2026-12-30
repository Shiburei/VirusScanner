using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using VirusScanner.Core.Analysis;
using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Scanning;

/// <param name="Processed">Files finished in any way (scanned, hash-only, excluded, unreadable); compare with <paramref name="Counted"/>.</param>
/// <param name="Counted">Files found by the separate counting pass so far; the total once <paramref name="CountDone"/>.</param>
/// <param name="Step">1 = file scan, 2 = VirusTotal and the outside scanners that are not done yet; out of <paramref name="Steps"/>.</param>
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
    /// <summary>A full scan takes hours; if the app is closed or the PC restarts, only this much has to be scanned again.</summary>
    static readonly TimeSpan SaveCleanEvery = TimeSpan.FromMinutes(5);
    // As many as ClamAV has threads: with fewer, the batches that wait for one slow archive leave most of its threads idle.
    static readonly int BatchesAtOnce = Math.Max(8, Environment.ProcessorCount);
    internal TimeProvider Time { get; init; } = TimeProvider.System;
    /// <summary>Asked once per scan, before the first VirusTotal request: (files to ask about, estimated time) -> go on? Null asks nobody and goes on.</summary>
    public Func<int, TimeSpan, Task<bool>>? ConfirmVt { get; init; }
    internal IReadOnlyList<string>? FlashRoots { get; init; }
    internal Func<string, IEnumerable<(string Path, bool IsDir)>>? ListDir { get; init; }
    /// <summary>When the last Flash or Full scan started; the next Flash scan looks at what changed after it.</summary>
    string BaselineFile => Path.Combine(p.Data, "flash-baseline.json");
    /// <summary>Files that scan could not read or finish. They may never change again, so the next Flash scan looks at them as well.</summary>
    string LeftOverFile => Path.Combine(p.Data, "flash-leftover.json");

    public async Task<ScanReport> RunAsync(ScanRequest req, IProgress<ScanProgress> progress, PauseGate pause, CancellationToken ct)
    {
        var started = DateTimeOffset.Now;
        var engineRuns = new List<EngineRun>();
        var scanStart = Time.GetUtcNow(); // before anything is listed, so a file that changes during the scan is seen by the next one
        var baseline = JsonStore.Load<DateTimeOffset?>(BaselineFile, () => null);
        var scanning = "Dosyalar taranıyor";
        if (req.Kind == ScanKind.Flash && baseline is null)
        {
            scanning = "İlk Şimşek tarama, Hızlı tarama olarak yapılıyor"; // shown all along, because it takes much longer
            req = req with { Kind = ScanKind.Quick };
            engineRuns.Add(new("Şimşek tarama", EngineStatus.Skipped, [], null, "Karşılaştırılacak önceki tarama yok; bu kez Hızlı tarama yapıldı"));
        }
        var detections = new ConcurrentBag<Detection>();
        var hashes = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hashOnly = new ConcurrentBag<string>();
        var unreadable = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase); // message -> path
        var unlisted = new ConcurrentBag<string>(); // folders
        var incomplete = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase); // message -> path; each engine has its own message
        var excludedByHash = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        // The outside scanners and the autostart check do not go through the file queue, so their findings are filtered here. Targets can also be registry keys.
        // They can also come across clamd's temporary copies, whose originals are scanned anyway.
        bool IsExcluded(string t) => excludedByHash.ContainsKey(t) || t.StartsWith(ClamAvEngine.TempRoot(p) + "\\", StringComparison.OrdinalIgnoreCase) || Path.IsPathFullyQualified(t) && exclusions.IsExcludedPath(t);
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
        bool? vtAllowed = null; // null: not asked yet
        var vtDeclined = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        List<TargetResult> Evaluate()
        {
            var byTarget = detections.GroupBy(d => d.Target, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => (IReadOnlyList<Detection>)g.ToList(), StringComparer.OrdinalIgnoreCase);
            return byTarget.Keys.Concat(heuristicTargets.Keys).Concat(hashOnly).Distinct(StringComparer.OrdinalIgnoreCase).Where(t => !IsExcluded(t)).Select(t =>
            {
                var d = byTarget.GetValueOrDefault(t) ?? [];
                var (hits, sig) = heuristicTargets.TryGetValue(t, out var h) ? h : ([], null);
                var vtr = vtResults.GetValueOrDefault(t);
                var (v, reasons) = VerdictEngine.Evaluate(d, vtr, hits, sig);
                return new TargetResult(t, hashes.GetValueOrDefault(t), v, reasons, d, hits, vtr);
            }).ToList();
        }
        // The outside scanners mostly wait for the disk or the cloud, so they run beside the file scan and beside VirusTotal.
        var running = outside.Where(s => s.IsAvailable(p)).Select(s => s.Name).Concat(vt is null ? [] : ["VirusTotal"]).ToList();
        void ReportRunning(string? finished = null)
        {
            lock (running)
            {
                if (finished != null) running.Remove(finished);
                if (step == 2) Report(running.Count > 0 ? "Çalışan araçlar: " + string.Join(", ", running) : "Sonuçlar hazırlanıyor");
            }
        }
        using var outsideCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var runs = new EngineRun?[outside.Count];
        var outsideDone = Task.CompletedTask;
        Task RunOutside() => Task.WhenAll(outside.Select((s, i) => Task.Run(async () =>
        {
            if (!s.IsAvailable(p)) { runs[i] = new(s.Name, EngineStatus.Skipped, [], null, $"{s.Name} bulunamadı"); return; }
            try { runs[i] = await s.RunAsync(p, req.Kind, outsideCts.Token); }
            catch (Exception e) when (e is not OperationCanceledException) { runs[i] = new(s.Name, EngineStatus.Failed, [], null, e.Message); }
            foreach (var d in runs[i]!.Detections) detections.Add(d);
            ReportRunning(s.Name);
        }, outsideCts.Token)));
        // Stops producer and hashers on every exit path (cancel, engine crash), not only on user cancel.
        using var pipelineCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var pct = pipelineCts.Token;

        try
        {
            Report("Başlangıçta çalışanlar ve süreçler toplanıyor");
            var extraDirs = extraQuickDirs?.Invoke() ?? [];
            List<string>? leftOver = []; // null: could not be read, so this scan must not replace it
            if (req.Kind == ScanKind.Flash)
                try { leftOver = JsonStore.Load<List<string>>(LeftOverFile, () => []); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { leftOver = null; }
            // ClamAV needs several seconds to load its signatures, so it starts while the targets are collected.
            var starting = Task.Run(() => startFileEngines(req, ct), CancellationToken.None);
            IReadOnlyList<string> changed = [];
            try
            {
                await Task.WhenAll(
                    Task.Run(() => persistence = collectPersistence(), ct),
                    Task.Run(() => processImages = collectProcessImages(), ct),
                    Task.Run(() => { if (req.Kind == ScanKind.Flash) changed = ChangedFiles.Since(baseline!.Value, FlashRoots ?? [.. ScanTargets.FixedDrives()], ScanTargets.FlashFilter(extraDirs, p.Root), ct); }, ct));
                Report("Tarama motorları başlatılıyor");
            }
            catch
            {
                try { await (await starting).DisposeAsync(); } catch (Exception) { } // the first error is the one to report
                throw;
            }
            outsideDone = RunOutside();
            await using (var set = await starting)
            {
                if (req.Kind == ScanKind.Flash)
                    engineRuns.Add(new("Şimşek tarama", EngineStatus.Ok, [], null, $"{baseline!.Value.ToLocalTime():dd.MM.yyyy HH:mm} sonrasında değişen {changed.Count:N0} dosya"
                        + (leftOver is { Count: > 0 } ? $" ve o taramada okunamayan ya da yarım kalan {leftOver.Count:N0} dosya" : "")));
                var clean = new CleanCache(p, Time);
                foreach (var m in set.Missing) engineRuns.Add(new(m.Split(' ')[0], EngineStatus.Skipped, [], null, m));
                var extraFiles = processImages.Concat(persistence.Select(x => x.ImagePath).OfType<string>()).Concat(changed).Concat(leftOver ?? []).ToList();
                var targets = ScanTargets.Enumerate(req.Kind, req.CustomRoot, extraFiles, extraDirs, p.Quarantine, onUnlisted: unlisted.Add, list: ListDir);

                // The scan queue holds at most 10,000 files, so it cannot tell the total; a separate pass only counts names.
                var counter = Task.Run(() =>
                {
                    try
                    {
                        foreach (var _ in ScanTargets.Enumerate(req.Kind, req.CustomRoot, extraFiles, extraDirs, p.Quarantine, forCounting: true, list: ListDir))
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
                // A folder full of archives would otherwise fill every batch, and all other files would wait for minutes. Unbounded, because
                // a full queue would stop the hashers, and with them the other files; it only holds paths.
                var archives = Channel.CreateUnbounded<string>();
                var hashers = Enumerable.Range(0, Environment.ProcessorCount).Select(_ => Task.Run(async () =>
                {
                    var head = new byte[16];
                    await foreach (var f in channel.Reader.ReadAllAsync(pct))
                    {
                        await pause.WaitAsync(pct);
                        if (YaraEngine.IsOwnListFile(f)) continue;
                        if (IsOwnFile(f) || exclusions.IsExcludedPath(f)) { Interlocked.Increment(ref skipped); continue; }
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
                            if (exclusions.IsExcludedHash(sha)) { excludedByHash[f] = 0; Interlocked.Increment(ref skipped); continue; }
                            hashes[f] = sha;
                            // Cheap checks on every file: an exe disguised as a document is suspicious on its own (spec S21).
                            var (mismatch, why) = FileFacts.ExtensionCheck(f, FileFacts.DetectType(head.AsSpan(0, n)));
                            if (mismatch) mismatches[f] = Heuristics.ExtensionHit(f, why);
                            if (len > HashOnlyAbove) { hashOnly.Add(f); Interlocked.Increment(ref done); continue; }
                            await (head[0] == 'P' && head[1] == 'K' && n > 1 ? archives : batch).Writer.WriteAsync(f, pct);
                        }
                        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                        {
                            unreadable[$"{f}: {e.Message}"] = f;
                        }
                    }
                }, pct)).ToList();
                var saver = Task.Run(async () =>
                {
                    using var t = new PeriodicTimer(SaveCleanEvery, Time);
                    while (await t.WaitForNextTickAsync(pct)) clean.Save();
                }, pct);
                var hashersDone = Task.WhenAll(hashers).ContinueWith(_ => { batch.Writer.TryComplete(); archives.Writer.TryComplete(); }, TaskScheduler.Default);

                try
                {
                    Task ScanAll(Channel<string> from, int size) => Parallel.ForEachAsync(Batches(from.Reader, size, ct), new ParallelOptions { MaxDegreeOfParallelism = BatchesAtOnce, CancellationToken = ct }, async (files, _) =>
                    {
                        await pause.WaitAsync(ct);
                        Report(scanning, files[^1]);
                        await ScanBatch(set.Engines, failedEngines, files, detections, unreadable, incomplete, hashes, clean, req.Kind is ScanKind.Quick or ScanKind.Flash, ct);
                        Interlocked.Add(ref done, files.Count);
                        Report(scanning);
                    });
                    async Task ScanOthers() { await ScanAll(batch, BatchSize); scanning = "Arşivler taranıyor"; }
                    await Task.WhenAll(ScanOthers(), ScanAll(archives, Math.Max(1, BatchSize / 5))); // small ones, so that the progress keeps moving
                    await Task.WhenAll(hashers);
                    await hashersDone;
                    await producer;
                }
                finally
                {
                    pipelineCts.Cancel();
                    try { await Task.WhenAll([.. hashers, producer, counter, saver]); } catch (OperationCanceledException) { }
                    clean.Save(); // also after a cancel, so the next scan continues from here
                }
                foreach (var e in set.Engines)
                    engineRuns.Add(failedEngines.TryGetValue(e.Name, out var err)
                        ? new(e.Name, EngineStatus.Failed, detections.Where(d => d.Engine == e.Name).ToList(), null, err)
                        : new(e.Name, EngineStatus.Ok, detections.Where(d => d.Engine == e.Name).ToList(), null,
                            e.RemembersClean && clean.Hits > 0 ? $"{clean.Hits:N0} dosya son {CleanCache.MaxAge.Days} günde tarandığı için yeniden taranmadı" : null));
                // A Quick scan leaves most folders out, so it only sets the first baseline. Nothing moves it unless both engines saw every file.
                if ((req.Kind is ScanKind.Full or ScanKind.Flash || req.Kind == ScanKind.Quick && baseline is null)
                    && req.Engines.Contains("ClamAV") && req.Engines.Contains("YARA") && set.Missing.Count == 0 && failedEngines.IsEmpty && leftOver is not null)
                {
                    try
                    {
                        JsonStore.Save(LeftOverFile, unreadable.Values.Concat(incomplete.Values).Distinct(StringComparer.OrdinalIgnoreCase).Order().ToList()); // first, so that a crash in between loses nothing
                        JsonStore.Save(BaselineFile, scanStart);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // the next Flash scan only looks further back
                }
            }
            // A valid signature lowers the score here too: updaters keep signed programs as "steam.exe.old".
            foreach (var (path, hits, sig) in await Task.Run(() => mismatches.AsParallel().WithCancellation(ct).Select(m =>
                     {
                         try { var x = Inspect(m.Key, SignatureChecker.Check(m.Key, onlineRevocation: false)); return (m.Key, x.Hits, x.Sig); }
                         catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return (m.Key, [m.Value], (SignatureInfo?)null); }
                     }).ToList(), ct))
                heuristicTargets[path] = (hits, sig);

            Report("Başlangıç öğeleri ve süreçler inceleniyor");
            foreach (var (path, hits, sig) in await Task.Run(() => AutostartHeuristics(persistence, processImages, ct), ct))
                heuristicTargets[path] = (heuristicTargets.TryGetValue(path, out var prev) ? [.. prev.Hits.Where(h => hits.All(x => x.Code != h.Code)), .. hits] : hits, sig);

            step = steps;
            ReportRunning();
            await Task.WhenAll(AskVirusTotal(), outsideDone);
            await AskVirusTotal(); // files that only an outside scanner found suspicious

            async Task AskVirusTotal()
            {
                if (vt is null || vtError != null) return;
                var candidates = Evaluate().Where(r => r.Sha256 != null && !vtResults.ContainsKey(r.Path) && (r.Verdict == Verdict.Suspicious || hashOnly.Contains(r.Path)))
                    .OrderByDescending(r => r.Verdict == Verdict.Suspicious).Take(VtLookupMax - vtResults.Count).ToList();
                var toAsk = candidates.Where(c => !vt.IsKnown(c.Sha256!)).Select(c => c.Sha256!).Distinct().Count();
                if (toAsk > 0) vtAllowed ??= ConfirmVt is null || await ConfirmVt(toAsk, VirusTotal.VtClient.Estimate(toAsk));
                ct.ThrowIfCancellationRequested();
                foreach (var c in candidates)
                {
                    if (vtAllowed == false && !vt.IsKnown(c.Sha256!)) { vtDeclined.Add(c.Path); continue; } // stored answers are free, so they still count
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
        finally
        {
            outsideCts.Cancel(); // they are done by now, unless the scan was cancelled or failed
            try { await outsideDone; } catch (OperationCanceledException) { }
        }
        engineRuns.AddRange(runs.OfType<EngineRun>());

        var results = Evaluate();
        if (vt is null) engineRuns.Add(new("VirusTotal", EngineStatus.Skipped, [], null, "API anahtarı yok"));
        else if (!cancelled || vtResults.Count > 0)
            engineRuns.Add(vtDeclined.Count > 0
                ? new("VirusTotal", EngineStatus.Skipped, [], null, $"sen istemediğin için {vtDeclined.Count} dosya sorulmadı")
                : vtError is null
                ? new("VirusTotal", EngineStatus.Ok, [], null, $"{vtResults.Count} dosya soruldu"
                    + (results.Count(r => r.Verdict == Verdict.Clean && r.Vt != null && r.Reasons.Count > 1) is > 0 and var cleared ? $", {cleared} şüpheli dosya temiz çıktı" : ""))
                : new("VirusTotal", EngineStatus.Failed, [], null, $"kullanılamadı: {vtError}"));
        var unchecked200 = hashOnly.Where(h => !vtResults.ContainsKey(h)).Select(big => $"{big}: 200 MB üstü; sadece hash alındı, VirusTotal ile kontrol edilemedi");

        var nonClean = results.Where(r => r.Verdict != Verdict.Clean).OrderByDescending(r => r.Verdict).ToList();
        var scanned = (int)Interlocked.Read(ref done);
        Report(cancelled ? "İptal edildi" : "Bitti");
        return new ScanReport(Guid.NewGuid(), req.Kind, started, DateTimeOffset.Now, nonClean, engineRuns, persistence, [],
            unreadable.Keys.Concat(unlisted).Concat(unchecked200).Concat(incomplete.Keys).OrderBy(x => x).ToList(),
            new ScanStats(scanned, (int)Interlocked.Read(ref skipped), Math.Max(0, scanned - nonClean.Select(r => r.Path).Concat(incomplete.Values).Distinct(StringComparer.OrdinalIgnoreCase).Count(hashes.ContainsKey))),
            Cancelled: cancelled);
    }

    /// <summary>
    /// The running exe and the YARA rules always match YARA rules, because they contain the patterns. Only rule file types are skipped
    /// in the rules folder, so a program hidden there is still scanned. clamd's temp folder holds copies of the files being scanned.
    /// </summary>
    bool IsOwnFile(string f) => f.Equals(Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)
        || f.StartsWith(ClamAvEngine.TempRoot(p) + "\\", StringComparison.OrdinalIgnoreCase)
        || f.StartsWith(p.Rules + "\\", StringComparison.OrdinalIgnoreCase) && Path.GetExtension(f).ToLowerInvariant() is ".yar" or ".yara" or ".yarc";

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
        ConcurrentBag<Detection> detections, ConcurrentDictionary<string, string> unreadable, ConcurrentDictionary<string, string> incomplete,
        ConcurrentDictionary<string, string> hashes, CleanCache clean, bool skipGaveUp, CancellationToken ct)
    {
        // Side by side: YARA uses the processor while ClamAV waits for the disk.
        await Task.WhenAll(engines.Where(e => !failed.ContainsKey(e.Name)).Select(e => Task.Run(async () =>
        {
            bool NeedsScan(string f)
            {
                if (!hashes.TryGetValue(f, out var sha)) return true;
                if (skipGaveUp && clean.IsKnownGaveUp(sha)) { incomplete[Rescan.Message(f, e.Name, Rescan.GaveUpBefore)] = f; return false; }
                return !clean.IsKnownClean(sha);
            }
            var batch = e.RemembersClean ? files.Where(NeedsScan).ToList() : files;
            if (batch.Count == 0) return;
            var notClean = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
            void Fail(Exception ex) => failed.TryAdd(e.Name, ex.Message.Length > 0 ? ex.Message : ex.GetType().Name);
            void OnIncomplete(IncompleteScan i)
            {
                notClean[i.Path] = 0;
                incomplete[Rescan.Message(i.Path, e.Name, i.Reason)] = i.Path;
                if (i.HitLimit && e.RemembersClean && hashes.TryGetValue(i.Path, out var sha)) clean.AddGaveUp(sha);
            }
            try
            {
                foreach (var d in await e.ScanFilesAsync(batch, ct, OnIncomplete))
                {
                    notClean[d.Target] = 0;
                    detections.Add(d);
                }
                if (e.RemembersClean) foreach (var f in batch.Where(f => !notClean.ContainsKey(f))) if (hashes.TryGetValue(f, out var sha)) clean.AddClean(sha); // another engine may have found it unreadable
            }
            catch (Exception ex) when (ex is not (IOException or UnauthorizedAccessException or OperationCanceledException))
            {
                // Engine itself broke (clamd died, YARA timeout/bad rules): drop it, keep scanning with the others.
                Fail(ex);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // One unreadable file fails the whole batch call; retry file by file to isolate it.
                foreach (var f in batch)
                {
                    try { foreach (var d in await e.ScanFilesAsync([f], ct, OnIncomplete)) detections.Add(d); }
                    catch (Exception ex2) when (ex2 is IOException or UnauthorizedAccessException)
                    {
                        if (hashes.TryRemove(f, out _)) unreadable[$"{f}: {ex2.Message}"] = f;
                    }
                    catch (Exception ex2) when (ex2 is not OperationCanceledException) { Fail(ex2); return; }
                }
            }
        }, ct)));
    }

    static (List<HeuristicHit> Hits, SignatureInfo? Sig, string Sha256) Inspect(string path, SignatureInfo? knownSig)
    {
        var facts = FileFacts.Compute(path, extractStrings: false);
        var sig = knownSig ?? (facts.DetectedType == "pe" ? SignatureChecker.Check(path) : null);
        var pe = facts.DetectedType == "pe" ? PeAnalyzer.Analyze(path) : null;
        return (Heuristics.ForFile(facts, pe, sig, null).ToList(), sig, facts.Sha256);
    }

    List<(string Path, IReadOnlyList<HeuristicHit> Hits, SignatureInfo? Sig)> AutostartHeuristics(
        IReadOnlyList<PersistenceEntry> persistence, IReadOnlyList<string> processImages, CancellationToken ct)
    {
        var paths = persistence.Select(x => x.ImagePath).OfType<string>().Concat(processImages)
            .Distinct(StringComparer.OrdinalIgnoreCase).Where(File.Exists).ToList();
        // About a thousand programs and DLLs are loaded at any time; hashing and checking them one by one took half a minute.
        return paths.AsParallel().AsOrdered().WithCancellation(ct).Select(path =>
        {
            try
            {
                var (hits, sig, sha) = Inspect(path, persistence.FirstOrDefault(x => string.Equals(x.ImagePath, path, StringComparison.OrdinalIgnoreCase))?.Signature);
                if (exclusions.IsExcludedHash(sha)) return (path, [], null);
                var auto = persistence.Where(x => string.Equals(x.ImagePath, path, StringComparison.OrdinalIgnoreCase))
                    .Select(x => Heuristics.ForAutostart(x with { Signature = sig })).OfType<HeuristicHit>().FirstOrDefault();
                if (auto != null) hits.Add(auto);
                return (Path: path, Hits: (IReadOnlyList<HeuristicHit>)hits, Sig: sig);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return (path, [], null); }
        }).Where(x => x.Hits.Count > 0).ToList();
    }
}
