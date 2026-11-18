namespace VirusScanner.Core;

public static class VerdictEngine
{
    public const int HeuristicThreshold = 3;
    public const int SignedDiscount = 2;
    public const int VtMaliciousMin = 5;

    public static (Verdict Verdict, IReadOnlyList<string> Reasons) Evaluate(
        IReadOnlyList<Detection> detections, VtResult? vt, IReadOnlyList<HeuristicHit> heuristics, SignatureInfo? signature)
    {
        var verdict = Verdict.Clean;
        var reasons = new List<string>();
        void Add(Verdict v, string reason)
        {
            if (v > verdict) verdict = v;
            reasons.Add(reason);
        }

        foreach (var d in detections.Where(d => d.IsDefinitive))
            Add(Verdict.Malicious, $"{d.Engine}: {d.ThreatName}");

        if (vt is { Status: VtStatus.Found, Malicious: > 0 })
            Add(vt.Malicious >= VtMaliciousMin ? Verdict.Malicious : Verdict.Suspicious,
                $"VirusTotal: {vt.Malicious}/{vt.Total} motor zararlı dedi");

        foreach (var d in detections.Where(d => !d.IsDefinitive))
            Add(Verdict.Suspicious, $"YARA kuralı: {d.ThreatName}");

        var score = Math.Max(0, heuristics.Sum(h => h.Points) - (signature?.Status == SignatureStatus.Valid ? SignedDiscount : 0));
        if (score >= HeuristicThreshold)
            Add(Verdict.Suspicious, $"Sezgisel puan {score} (eşik {HeuristicThreshold}): {string.Join(", ", heuristics.Select(h => h.Description))}");

        if (reasons.Count == 0) reasons.Add("Hiçbir motor veya sezgisel kontrol tehdit bulmadı");
        return (verdict, reasons);
    }
}
