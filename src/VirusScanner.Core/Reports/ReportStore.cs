using System.Text.Json;

namespace VirusScanner.Core.Reports;

/// <param name="State">"Tamamlandı", or what is missing from the scan.</param>
public sealed record ReportInfo(string JsonPath, ScanKind Kind, DateTimeOffset StartedAt, int ThreatCount, TimeSpan Duration, int FilesScanned, string State)
{
    public string KindText => Text(Kind);

    public static string Text(ScanKind kind) => kind switch
    {
        ScanKind.Quick => "Hızlı tarama", ScanKind.Full => "Tam tarama", ScanKind.Custom => "Özel tarama",
        ScanKind.File => "Dosya analizi", ScanKind.Flash => "Şimşek tarama", _ => "Ağ taraması",
    };
}

public sealed class ReportStore(AppPaths p)
{
    public string Save(ScanReport r)
    {
        Directory.CreateDirectory(p.Reports);
        var stem = $"{r.StartedAt.ToLocalTime():yyyyMMdd-HHmmss}-{r.Kind.ToString().ToLowerInvariant()}";
        var json = Path.Combine(p.Reports, stem + ".json");
        for (int i = 2; File.Exists(json); i++) json = Path.Combine(p.Reports, $"{stem}-{i}.json");
        Update(json, r);
        return json;
    }

    /// <summary>Replaces a saved report, when its unfinished files were scanned again.</summary>
    public void Update(string json, ScanReport r)
    {
        JsonStore.Save(json, r);
        File.WriteAllText(Path.ChangeExtension(json, ".html"), HtmlReport.Render(r));
    }

    public IReadOnlyList<ReportInfo> List() => LoadAll().Select(x => new ReportInfo(x.Path, x.Report.Kind, x.Report.StartedAt,
            x.Report.Results.Count(r => r.Verdict != Verdict.Clean) + x.Report.Network.Count(n => n.Severity == FindingSeverity.Danger),
            x.Report.FinishedAt - x.Report.StartedAt, x.Report.Stats.FilesScanned, StateOf(x.Report)))
        .ToList();

    static string StateOf(ScanReport r)
    {
        var parts = new List<string>();
        if (r.Cancelled) parts.Add("İptal edildi");
        if (ScanHistory.UnfinishedEngines(r) is { Count: > 0 } missing) parts.Add($"{string.Join(", ", missing)} eksik");
        if (parts.Count == 0) parts.Add("Tamamlandı");
        if (Scanning.Rescan.CountUnfinished(r) is > 0 and var n) parts.Add($"{n:N0} dosya yarım tarandı");
        return string.Join(" · ", parts);
    }

    /// <summary>All readable reports, newest first.</summary>
    public IReadOnlyList<(string Path, ScanReport Report)> LoadAll()
    {
        if (!Directory.Exists(p.Reports)) return [];
        var res = new List<(string, ScanReport)>();
        foreach (var f in Directory.GetFiles(p.Reports, "*.json"))
        {
            try { res.Add((f, Load(f))); }
            catch (Exception e) when (e is JsonException or IOException or InvalidDataException) { /* skip unreadable report */ }
        }
        return res.OrderByDescending(x => x.Item2.StartedAt).ToList();
    }

    public ScanReport Load(string jsonPath) =>
        JsonSerializer.Deserialize<ScanReport>(File.ReadAllText(jsonPath), JsonStore.Options)
        ?? throw new InvalidDataException("Rapor okunamadı: " + jsonPath);
}
