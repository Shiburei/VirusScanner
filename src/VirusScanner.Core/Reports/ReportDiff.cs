namespace VirusScanner.Core.Reports;

public sealed record ReportDiffResult(IReadOnlyList<TargetResult> NewThreats, IReadOnlyList<TargetResult> ResolvedThreats,
    IReadOnlyList<PersistenceEntry> NewPersistence, IReadOnlyList<PersistenceEntry> RemovedPersistence);

public static class ReportDiff
{
    public static ReportDiffResult Compare(ScanReport older, ScanReport newer)
    {
        static string TKey(TargetResult r) => $"{r.Path}|{r.Detections.FirstOrDefault()?.ThreatName ?? r.Verdict.ToString()}".ToLowerInvariant();
        var oldT = older.Results.Where(r => r.Verdict != Verdict.Clean).ToDictionary(TKey, r => r);
        var newT = newer.Results.Where(r => r.Verdict != Verdict.Clean).ToDictionary(TKey, r => r);
        var oldP = older.Persistence.ToDictionary(p => p.Key.ToLowerInvariant(), p => p);
        var newP = newer.Persistence.ToDictionary(p => p.Key.ToLowerInvariant(), p => p);
        return new(
            newT.Where(kv => !oldT.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(),
            oldT.Where(kv => !newT.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(),
            newP.Where(kv => !oldP.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(),
            oldP.Where(kv => !newP.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList());
    }
}
