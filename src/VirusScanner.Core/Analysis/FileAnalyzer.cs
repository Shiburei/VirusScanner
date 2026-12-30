namespace VirusScanner.Core.Analysis;

public sealed record FileReport(FileFacts Facts, SignatureInfo? Signature, PeInfo? Pe, ContainerInfo? Container,
    IReadOnlyList<TargetResult> InnerFiles, IReadOnlyList<EngineRun> Engines, IReadOnlyList<HeuristicHit> Heuristics,
    VtResult? Vt, Verdict Verdict, IReadOnlyList<string> Reasons)
{
    /// <summary>Engines that did not run, or did not see the whole file. The archive note is no engine: the engines still scan the archive itself.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<string> UnfinishedEngines =>
        Engines.Where(e => e.Engine != FileAnalyzer.ArchiveContents && (e.Status != EngineStatus.Ok || e.Error != null)).Select(e => e.Engine).ToList();

    /// <summary>Nothing was found, but not every engine looked, so this must not be shown as "clean".</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsIncomplete => Verdict == Verdict.Clean && UnfinishedEngines.Count > 0;
}

/// <param name="missing">Turkish reasons for engines that could not start; see <see cref="FileEngineSet.Missing"/>.</param>
public sealed class FileAnalyzer(IReadOnlyList<IFileEngine> engines, IVtLookup? vt, IReadOnlyList<string>? missing = null)
{
    internal const string ArchiveContents = "Arşiv içeriği";
    const string IncompleteText = "Eksik kontrol edildi";
    static readonly VtResult VtDisabled = new(VtStatus.Disabled, 0, 0, 0, [], null, "VirusTotal API anahtarı girilmedi");

    public async Task<FileReport> AnalyzeAsync(string path, CancellationToken ct)
    {
        path = Path.GetFullPath(path);
        var facts = FileFacts.Compute(path);
        // The signature check and VirusTotal mostly wait for the network, so they run beside the engines.
        var sigTask = Task.Run(() => facts.DetectedType == "pe" ? SignatureChecker.Check(path) : null, ct);
        var vtTask = vt is null ? Task.FromResult(VtDisabled) : vt.LookupAsync(facts.Sha256, ct);
        var pe = facts.DetectedType == "pe" ? PeAnalyzer.Analyze(path) : null;
        var container = ContainerInspector.Inspect(path, facts.DetectedType);

        var tempDir = Path.Combine(Path.GetTempPath(), "vs-inner-" + Guid.NewGuid().ToString("N"));
        try
        {
            var (inner, skippedEntries) = ContainerInspector.IsZipLike(facts.DetectedType) && container is { Entries.Count: > 0 }
                ? ContainerInspector.ExtractForScan(path, tempDir) : ([], []);

            var skipped = skippedEntries.ToList();
            var files = (IReadOnlyList<string>)[path, .. inner.Select(x => x.Path)];
            var results = await Task.WhenAll(engines.Select(e => Task.Run(async () =>
            {
                try
                {
                    string? note = null;
                    var d = await e.ScanFilesAsync(files, ct, i => note = "tam taranamadı: " + i.Reason);
                    return (Run: new EngineRun(e.Name, EngineStatus.Ok, d.Where(x => Same(x.Target, path)).ToList(), null, note), Detections: d);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    return (new EngineRun(e.Name, EngineStatus.Failed, [], null, ex.Message), []);
                }
            }, ct)));
            var runs = results.Select(r => r.Run).ToList();
            var allDetections = results.SelectMany(r => r.Detections).ToList();

            var innerResults = new List<TargetResult>();
            foreach (var (file, name) in inner)
            {
                var dets = allDetections.Where(d => Same(d.Target, file)).ToList();
                try { innerResults.Add(InnerResult($"{path} > {name}", file, dets)); }
                // The antivirus on this PC may take an extracted file away; what our engines found in it still counts.
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (dets.Count == 0) { skipped.Add($"{name} ({ex.Message})"); continue; }
                    var (v, r) = VerdictEngine.Evaluate(dets, null, [], null);
                    innerResults.Add(new($"{path} > {name}", null, v, r, dets.Select(d => d with { Target = $"{path} > {name}" }).ToList(), [], null));
                }
            }
            if (skipped.Count > 0)
                runs.Add(new(ArchiveContents, EngineStatus.Skipped, [], null,
                    $"{skipped.Count} dosya tek tek incelenmedi: {string.Join(", ", skipped.Take(5))}{(skipped.Count > 5 ? $" ve {skipped.Count - 5} tane daha" : "")}"));

            runs.AddRange((missing ?? []).Select(m => new EngineRun(m.Split(' ')[0], EngineStatus.Skipped, [], null, m)));

            var vtResult = await vtTask;
            var sig = await sigTask;
            var hits = Heuristics.ForFile(facts, pe, sig, container);
            var draft = new FileReport(facts, sig, pe, container, innerResults, runs, hits, vtResult, Verdict.Clean, []);
            return WithVt(draft, vtResult);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch (IOException) { }
        }
    }

    /// <summary>Recomputes verdict and reasons with a (new) VirusTotal result, e.g. after an upload.</summary>
    public static FileReport WithVt(FileReport r, VtResult vt)
    {
        var own = r.Engines.SelectMany(e => e.Detections).ToList();
        var (verdict, reasonsRo) = VerdictEngine.Evaluate(own, vt, r.Heuristics, r.Signature);
        var reasons = reasonsRo.ToList();
        foreach (var inner in r.InnerFiles.Where(x => x.Verdict != Verdict.Clean))
        {
            if (verdict == Verdict.Clean) reasons.Clear();
            if (inner.Verdict > verdict) verdict = inner.Verdict;
            reasons.Add($"Arşiv içinde: {inner.Path.Split(" > ").Last()} ({VerdictText(inner.Verdict)})");
        }
        var now = r with { Vt = vt, Verdict = verdict };
        if (now.IsIncomplete)
        {
            reasons.Remove(VerdictEngine.NothingFound);
            reasons.Insert(0, $"{string.Join(", ", now.UnfinishedEngines)} dosyaya tam bakamadı. Diğer kontroller tehdit bulmadı, ama dosya temiz sayılmaz.");
        }
        return now with { Reasons = reasons };
    }

    public static string VerdictText(FileReport r) => r.IsIncomplete ? IncompleteText : VerdictText(r.Verdict);

    public static string VerdictText(Verdict v) => v switch
    {
        Verdict.Malicious => "Zararlı",
        Verdict.Suspicious => "Şüpheli",
        _ => "Temiz",
    };

    static TargetResult InnerResult(string display, string file, IReadOnlyList<Detection> dets)
    {
        var f = FileFacts.Compute(file, extractStrings: false);
        var s = f.DetectedType == "pe" ? SignatureChecker.Check(file) : null;
        var p = f.DetectedType == "pe" ? PeAnalyzer.Analyze(file) : null;
        var hits = Heuristics.ForFile(f, p, s, null);
        var (v, r) = VerdictEngine.Evaluate(dets, null, hits, s);
        return new TargetResult(display, f.Sha256, v, r, dets.Select(d => d with { Target = display }).ToList(), hits, null);
    }

    static bool Same(string a, string b) => string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);
}
