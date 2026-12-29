namespace VirusScanner.Core.Analysis;

/// <summary>Point table from spec S21; VerdictEngine applies the threshold (3) and the signed discount (−2).</summary>
public static class Heuristics
{
    public const double HighEntropy = 7.2;

    /// <summary>Suspicious on its own only for a disguise; "plugin.asi" or "x.tmp" needs other signs too.</summary>
    public static HeuristicHit ExtensionHit(string path, string? reason) =>
        new("EXT_MISMATCH", FileFacts.IsDisguised(path) ? 3 : 1, "uzantı uyuşmazlığı: " + reason);

    public static IReadOnlyList<HeuristicHit> ForFile(FileFacts f, PeInfo? pe, SignatureInfo? sig, ContainerInfo? c)
    {
        var hits = new List<HeuristicHit>();
        if (pe != null)
        {
            if (sig?.Status != SignatureStatus.Valid) hits.Add(new("UNSIGNED_PE", 1, "imzasız"));
            if (pe.Sections.Any(s => s.Executable && s.Entropy >= HighEntropy)) hits.Add(new("HIGH_ENTROPY", 1, "yüksek entropi (paketlenmiş/şifrelenmiş kod)"));
            if (pe.SuspiciousImports.Count >= 2) hits.Add(new("SUSPICIOUS_IMPORTS", 1, "şüpheli API: " + string.Join(", ", pe.SuspiciousImports)));
        }
        if (f.ExtensionMismatch) hits.Add(ExtensionHit(f.Path, f.MismatchReason));
        if (c != null)
        {
            if (c.HasMacros) hits.Add(new("OFFICE_MACRO", 1, "Office makrosu"));
            if (c.PdfJavaScript > 0 && (c.PdfAutoAction > 0 || c.PdfLaunch > 0)) hits.Add(new("PDF_ACTIVE", 2, "PDF otomatik çalışan JavaScript"));
            else if (c.PdfJavaScript > 0) hits.Add(new("PDF_ACTIVE", 1, "PDF JavaScript içeriyor"));
            if (c.HasEncryptedEntries) hits.Add(new("ENCRYPTED_ARCHIVE", 1, "şifreli arşiv"));
        }
        return hits;
    }

    public static HeuristicHit? ForAutostart(PersistenceEntry e)
    {
        if (e.ImagePath is null || e.Signature?.Status == SignatureStatus.Valid) return null;
        var p = e.ImagePath;
        bool risky = p.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase)
                  || p.StartsWith(@"C:\Windows\Temp\", StringComparison.OrdinalIgnoreCase)
                  || p.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase)
                  || p.StartsWith(@"C:\ProgramData\", StringComparison.OrdinalIgnoreCase);
        return risky ? new("AUTOSTART_TEMP_UNSIGNED", 3, "Temp/AppData'dan başlangıçta çalışan imzasız dosya") : null;
    }
}
