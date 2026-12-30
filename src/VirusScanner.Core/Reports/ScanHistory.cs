namespace VirusScanner.Core.Reports;

public enum PcLevel { Ok, Attention, Danger }
public enum PcAction { FlashScan, QuickScan, Update, ShowFindings }

/// <param name="ReportPath">The report to open for <see cref="PcAction.ShowFindings"/>.</param>
public sealed record PcStatus(PcLevel Level, string Title, string Detail, PcAction Action, string? ReportPath = null);

/// <summary>What the saved reports say together. A later, narrower scan never hides what an earlier, wider one found.</summary>
public static class ScanHistory
{
    static readonly TimeSpan ScanMaxAge = TimeSpan.FromDays(7), SignatureMaxAge = TimeSpan.FromDays(3);

    static bool IsPcScan(ScanReport r) => r.Kind is ScanKind.Quick or ScanKind.Full or ScanKind.Custom or ScanKind.Flash;

    /// <summary>Only a finished scan with both file engines may count as "the PC was scanned" or replace older findings.</summary>
    static bool IsComplete(ScanReport r) => !r.Cancelled
        && r.EngineRuns.Any(e => e is { Engine: "ClamAV", Status: EngineStatus.Ok }) && r.EngineRuns.Any(e => e is { Engine: "YARA", Status: EngineStatus.Ok });

    /// <summary>Engines that did not see every file. VirusTotal is left out: without it nothing is missed, only less is confirmed.</summary>
    public static IReadOnlyList<string> UnfinishedEngines(ScanReport r) =>
        r.EngineRuns.Where(e => e.Engine is "ClamAV" or "YARA" && e.Status != EngineStatus.Ok
            || e.Engine != "VirusTotal" && e.Status is EngineStatus.Failed or EngineStatus.TimedOut).Select(e => e.Engine).Distinct().ToList();

    /// <summary>A warning when a file engine did not see every file, so "no findings" must not be read as "clean"; null when all is well.</summary>
    public static string? Unfinished(ScanReport r)
    {
        var names = UnfinishedEngines(r);
        return names.Count == 0 ? null : $"{string.Join(", ", names)} taramayı tamamlayamadı; bazı dosyalar eksik kontrol edildi. Bu sonuca güvenme, taramayı tekrarla.";
    }

    /// <summary>Findings no later scan of the same or wider reach has checked again, newest first.</summary>
    static IEnumerable<(string ReportPath, TargetResult Finding)> Findings(IEnumerable<(string Path, ScanReport Report)> newestFirst)
    {
        var quickDone = false;
        var ranLater = new HashSet<string>(); // engines that finished in a newer scan
        foreach (var (path, r) in newestFirst.Where(x => IsPcScan(x.Report)))
        {
            if (!(quickDone && r.Kind == ScanKind.Quick))
                foreach (var f in r.Results.Where(f => f.Verdict != Verdict.Clean))
                {
                    // Without a path ("MSRT") there is no file to check or quarantine, so the tool's own next run decides.
                    if (!Path.IsPathFullyQualified(f.Path) && f.Detections.Count > 0 && f.Detections.All(d => ranLater.Contains(d.Engine))) continue;
                    yield return (path, f);
                }
            if (!r.Cancelled) ranLater.UnionWith(r.EngineRuns.Where(e => e.Status == EngineStatus.Ok).Select(e => e.Engine));
            if (!IsComplete(r)) continue;
            if (r.Kind == ScanKind.Full) yield break;
            quickDone |= r.Kind == ScanKind.Quick;
        }
    }

    /// <param name="handled">True for a finding the user already dealt with (file gone, or marked as a false positive).</param>
    /// <param name="disconnected">True for a finding on a drive that is not there now: no danger at the moment, so it comes last.</param>
    public static PcStatus Evaluate(IReadOnlyList<(string Path, ScanReport Report)> newestFirst, DateTimeOffset? signatures,
        Func<TargetResult, bool> handled, DateTimeOffset now, Func<TargetResult, bool>? disconnected = null)
    {
        var all = Findings(newestFirst).Where(f => !handled(f.Finding)).DistinctBy(f => f.Finding.Path, StringComparer.OrdinalIgnoreCase).ToLookup(f => disconnected?.Invoke(f.Finding) == true);
        var (open, away) = (all[false].ToList(), all[true].ToList());
        var last = newestFirst.Select(x => x.Report).FirstOrDefault(r => IsPcScan(r) && r.Kind != ScanKind.Custom && IsComplete(r));
        var lastWide = newestFirst.Select(x => x.Report).FirstOrDefault(r => r.Kind is ScanKind.Quick or ScanKind.Full && IsComplete(r));
        var lastText = last is null ? "Henüz tamamlanmış bir tarama yok." : $"Son tarama: {ReportInfo.Text(last.Kind)}, {Ago(now - last.StartedAt)}.";

        if (open.FirstOrDefault(f => f.Finding.Verdict == Verdict.Malicious) is { ReportPath: not null } bad)
            return new(PcLevel.Danger, $"{open.Count(f => f.Finding.Verdict == Verdict.Malicious)} tehdit hâlâ bilgisayarında",
                $"Bulguları aç ve dosyaları karantinaya al. {lastText}", PcAction.ShowFindings, bad.ReportPath);
        if (open.Count > 0)
            return new(PcLevel.Attention, $"{open.Count} şüpheli dosya kararını bekliyor",
                $"Şüpheli, zararlı demek değildir. Karantinaya al ya da yanlış pozitif olarak işaretle. {lastText}", PcAction.ShowFindings, open[0].ReportPath);
        if (lastWide is null)
            return new(PcLevel.Attention, "Bu bilgisayar henüz taranmadı", "İlk tarama yarım saatten uzun sürebilir; sonrakiler çok daha kısadır.", PcAction.QuickScan);
        if (signatures is null || now - signatures > SignatureMaxAge)
            return new(PcLevel.Attention, "Virüs imzaları güncel değil",
                (signatures is null ? "Henüz hiç güncellenmedi. " : $"Son güncelleme: {Ago(now - signatures.Value)}. ") + lastText, PcAction.Update);
        if (now - lastWide.StartedAt > ScanMaxAge)
            return new(PcLevel.Attention, "Yeni bir tarama zamanı", $"Son Hızlı veya Tam tarama: {Ago(now - lastWide.StartedAt)}. Eski dosyalar yeni imzalarla yeniden kontrol edilmeli.", PcAction.QuickScan);
        if (away.Count > 0)
            return new(PcLevel.Attention, $"{away.Count} bulgu takılı olmayan bir diskte",
                $"Diski takıp dosyaları karantinaya al. Disk artık sende değilse tamamlanan bir Tam tarama bu uyarıyı kapatır. {lastText}", PcAction.ShowFindings, away[0].ReportPath);
        return new(PcLevel.Ok, "Bilinen bir tehdit yok", lastText, PcAction.FlashScan);
    }

    static string Ago(TimeSpan t) => t.TotalMinutes < 2 ? "az önce" : t.TotalHours < 1 ? $"{(int)t.TotalMinutes} dakika önce"
        : t.TotalDays < 1 ? $"{(int)t.TotalHours} saat önce" : $"{(int)t.TotalDays} gün önce";

    /// <summary>Plain sentences for the user; null when there is nothing to compare.</summary>
    public static (string Title, IReadOnlyList<string> Lines)? WhatChanged(IReadOnlyList<(string Path, ScanReport Report)> olderNewestFirst, ScanReport now)
    {
        var older = olderNewestFirst.Select(x => x.Report).Where(IsPcScan).ToList();
        if (older.FirstOrDefault(r => r.Persistence.Count > 0) is not { } prev) return null;
        var lines = new List<string>();

        var known = Findings(olderNewestFirst).Select(f => f.Finding.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var threats = now.Results.Where(r => r.Verdict != Verdict.Clean && !known.Contains(r.Path)).Select(r => Path.GetFileName(r.Path)).ToList();
        if (threats.Count > 0) lines.Add($"{threats.Count} yeni bulgu: {Some(threats)}");
        // "Gone" is only true when this scan looked at the same places again.
        if (now.Kind is ScanKind.Quick or ScanKind.Full && IsComplete(now) && older.FirstOrDefault(r => r.Kind == now.Kind && IsComplete(r)) is { } same
            && ReportDiff.Compare(same, now).ResolvedThreats.Where(r => now.Results.All(n => !n.Path.Equals(r.Path, StringComparison.OrdinalIgnoreCase))).ToList() is { Count: > 0 } gone)
            lines.Add($"{gone.Count} bulgu artık yok: {Some(gone.Select(r => Path.GetFileName(r.Path)))}");

        if (now.Persistence.Count > 0) // empty when the scan was cancelled before it listed them
        {
            var d = ReportDiff.Compare(prev, now);
            void Startup(string what, IReadOnlyList<PersistenceEntry> items)
            {
                if (items.Count == 0) return;
                var risky = items.Where(Unverified).ToList();
                lines.Add($"{items.Count} {what}: {Some(risky.Concat(items.Except(risky)).Select(ShortName))}{(risky.Count > 0 ? $" — {risky.Count} tanesinin geçerli imzası yok" : "")}");
            }
            Startup("yeni başlangıç öğesi", d.NewPersistence);
            Startup("başlangıç öğesi artık başka bir komut çalıştırıyor", d.ChangedPersistence);
            if (d.RemovedPersistence.Count > 0) lines.Add($"{d.RemovedPersistence.Count} başlangıç öğesi kaldırılmış: {Some(d.RemovedPersistence.Select(ShortName))}");
        }
        if (lines.Count == 0 && now.Cancelled) return null; // it saw too little to say that nothing changed
        if (lines.Count == 0) lines.Add("Yeni bulgu veya yeni başlangıç öğesi yok.");
        return ($"Geçen taramadan beri ne değişti? ({prev.StartedAt.ToLocalTime():dd.MM.yyyy HH:mm})", lines);
    }

    // Browser extensions are never signed, so a missing signature says nothing about them.
    static bool Unverified(PersistenceEntry e) => e.Kind != PersistenceKind.BrowserExtension && e.Signature?.Status != SignatureStatus.Valid;

    static string ShortName(PersistenceEntry e) => e.DisplayName.TrimStart('\\');

    static string Some(IEnumerable<string> names)
    {
        var l = names.ToList();
        return string.Join(", ", l.Take(4)) + (l.Count > 4 ? $" ve {l.Count - 4} tane daha" : "");
    }
}
