using System.Text.RegularExpressions;

namespace VirusScanner.Core.Reports;

/// <param name="ChangedPersistence">Same entry, but it now starts something else. A signed program that only moved (an update) is left out.</param>
public sealed record ReportDiffResult(IReadOnlyList<TargetResult> NewThreats, IReadOnlyList<TargetResult> ResolvedThreats,
    IReadOnlyList<PersistenceEntry> NewPersistence, IReadOnlyList<PersistenceEntry> RemovedPersistence, IReadOnlyList<PersistenceEntry> ChangedPersistence);

public static partial class ReportDiff
{
    // Windows gives per-user services a new suffix at every sign-in (CDPUserSvc_b4753), which is not a new service.
    [GeneratedRegex(@"_[0-9a-f]{4,8}(?=\||$)", RegexOptions.IgnoreCase)]
    private static partial Regex PerUserSuffix();

    static string PKey(PersistenceEntry p) => (p.Kind == PersistenceKind.Service ? PerUserSuffix().Replace(p.Key, "") : p.Key).ToLowerInvariant();

    static Dictionary<string, PersistenceEntry> ByKey(ScanReport r) => r.Persistence.DistinctBy(PKey).ToDictionary(PKey);

    public static ReportDiffResult Compare(ScanReport older, ScanReport newer)
    {
        static string TKey(TargetResult r) => $"{r.Path}|{r.Detections.FirstOrDefault()?.ThreatName ?? r.Verdict.ToString()}".ToLowerInvariant();
        var oldT = older.Results.Where(r => r.Verdict != Verdict.Clean).DistinctBy(TKey).ToDictionary(TKey);
        var newT = newer.Results.Where(r => r.Verdict != Verdict.Clean).DistinctBy(TKey).ToDictionary(TKey);
        var oldP = ByKey(older);
        var newP = ByKey(newer);
        return new(
            newT.Where(kv => !oldT.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(),
            oldT.Where(kv => !newT.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(),
            newP.Where(kv => !oldP.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(),
            oldP.Where(kv => !newP.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(),
            newP.Where(kv => oldP.TryGetValue(kv.Key, out var o) && StartsSomethingElse(o, kv.Value)).Select(kv => kv.Value).ToList());
    }

    static bool StartsSomethingElse(PersistenceEntry o, PersistenceEntry n)
    {
        if (n.Kind == PersistenceKind.BrowserExtension || o.Command.Equals(n.Command, StringComparison.OrdinalIgnoreCase)) return false;
        var sameFile = string.Equals(o.ImagePath, n.ImagePath, StringComparison.OrdinalIgnoreCase); // then only the arguments differ
        var sameSigner = n.Signature is { Status: SignatureStatus.Valid, Signer: not null } && n.Signature.Signer == o.Signature?.Signer;
        return sameFile || !sameSigner;
    }
}
