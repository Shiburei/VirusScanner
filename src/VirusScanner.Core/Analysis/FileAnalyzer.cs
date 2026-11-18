namespace VirusScanner.Core.Analysis;

public sealed record FileReport(FileFacts Facts, SignatureInfo? Signature, PeInfo? Pe, ContainerInfo? Container,
    IReadOnlyList<TargetResult> InnerFiles, IReadOnlyList<EngineRun> Engines, IReadOnlyList<HeuristicHit> Heuristics,
    VtResult? Vt, Verdict Verdict, IReadOnlyList<string> Reasons);

public sealed class FileAnalyzer(IReadOnlyList<IFileEngine> engines, IVtLookup? vt)
{
    static readonly VtResult VtDisabled = new(VtStatus.Disabled, 0, 0, 0, [], null, "VirusTotal API anahtarı girilmedi");

    public async Task<FileReport> AnalyzeAsync(string path, CancellationToken ct)
    {
        path = Path.GetFullPath(path);
        var facts = FileFacts.Compute(path);
        var sig = facts.DetectedType == "pe" ? SignatureChecker.Check(path) : null;
        var pe = facts.DetectedType == "pe" ? PeAnalyzer.Analyze(path) : null;
        var container = ContainerInspector.Inspect(path, facts.DetectedType);

        var tempDir = Path.Combine(Path.GetTempPath(), "vs-inner-" + Guid.NewGuid().ToString("N"));
        try
        {
            var inner = ContainerInspector.IsZipLike(facts.DetectedType) && container is { Entries.Count: > 0 }
                ? ContainerInspector.ExtractForScan(path, tempDir) : [];

            var runs = new List<EngineRun>();
            var allDetections = new List<Detection>();
            foreach (var e in engines)
            {
                try
                {
                    var d = await e.ScanFilesAsync([path, .. inner], ct);
                    allDetections.AddRange(d);
                    runs.Add(new(e.Name, EngineStatus.Ok, d.Where(x => Same(x.Target, path)).ToList(), null, null));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    runs.Add(new(e.Name, EngineStatus.Failed, [], null, ex.Message));
                }
            }

            var innerResults = inner.Select(f => InnerResult(path, f, allDetections.Where(d => Same(d.Target, f)).ToList())).ToList();

            var vtResult = vt is null ? VtDisabled : await vt.LookupAsync(facts.Sha256, ct);
            var hits = Heuristics.ForFile(facts, pe, sig, container);
            var own = allDetections.Where(d => Same(d.Target, path)).ToList();
            var (verdict, reasonsRo) = VerdictEngine.Evaluate(own, vtResult, hits, sig);
            var reasons = reasonsRo.ToList();
            foreach (var r in innerResults.Where(r => r.Verdict != Verdict.Clean))
            {
                if (verdict == Verdict.Clean) reasons.Clear();
                if (r.Verdict > verdict) verdict = r.Verdict;
                reasons.Add($"Arşiv içinde: {r.Path.Split(" > ").Last()} ({VerdictText(r.Verdict)})");
            }
            return new FileReport(facts, sig, pe, container, innerResults, runs, hits, vtResult, verdict, reasons);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch (IOException) { }
        }
    }

    public static string VerdictText(Verdict v) => v switch
    {
        Verdict.Malicious => "Zararlı",
        Verdict.Suspicious => "Şüpheli",
        _ => "Temiz",
    };

    static TargetResult InnerResult(string archive, string file, IReadOnlyList<Detection> dets)
    {
        var f = FileFacts.Compute(file, extractStrings: false);
        var s = f.DetectedType == "pe" ? SignatureChecker.Check(file) : null;
        var p = f.DetectedType == "pe" ? PeAnalyzer.Analyze(file) : null;
        var hits = Heuristics.ForFile(f, p, s, null);
        var (v, r) = VerdictEngine.Evaluate(dets, null, hits, s);
        var display = $"{archive} > {ContainerInspector.EntryNameOf(file)}";
        return new TargetResult(display, f.Sha256, v, r, dets.Select(d => d with { Target = display }).ToList(), hits, null);
    }

    static bool Same(string a, string b) => string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);
}
