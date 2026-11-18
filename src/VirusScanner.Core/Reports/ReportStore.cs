using System.Text.Json;

namespace VirusScanner.Core.Reports;

public sealed record ReportInfo(string JsonPath, ScanKind Kind, DateTimeOffset StartedAt, int ThreatCount)
{
    public string KindText => Kind switch
    {
        ScanKind.Quick => "Hızlı tarama", ScanKind.Full => "Tam tarama", ScanKind.Custom => "Özel tarama",
        ScanKind.File => "Dosya analizi", _ => "Ağ taraması",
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
        JsonStore.Save(json, r);
        File.WriteAllText(Path.ChangeExtension(json, ".html"), HtmlReport.Render(r));
        return json;
    }

    public IReadOnlyList<ReportInfo> List()
    {
        if (!Directory.Exists(p.Reports)) return [];
        var res = new List<ReportInfo>();
        foreach (var f in Directory.GetFiles(p.Reports, "*.json"))
        {
            try
            {
                var r = Load(f);
                res.Add(new(f, r.Kind, r.StartedAt, r.Results.Count(x => x.Verdict != Verdict.Clean) + r.Network.Count(n => n.Severity == FindingSeverity.Danger)));
            }
            catch (Exception e) when (e is JsonException or IOException or InvalidDataException) { /* skip unreadable report */ }
        }
        return res.OrderByDescending(x => x.StartedAt).ToList();
    }

    public ScanReport Load(string jsonPath) =>
        JsonSerializer.Deserialize<ScanReport>(File.ReadAllText(jsonPath), JsonStore.Options)
        ?? throw new InvalidDataException("Rapor okunamadı: " + jsonPath);
}
