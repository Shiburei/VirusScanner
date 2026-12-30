using VirusScanner.Core.Reports;

namespace VirusScanner.Core.Tests;

public class ScanHistoryTests
{
    static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-19T12:00:00Z");
    static readonly EngineRun[] Both = [new("ClamAV", EngineStatus.Ok, [], null, null), new("YARA", EngineStatus.Ok, [], null, null)];

    static TargetResult Hit(string path, Verdict v = Verdict.Malicious) => new(path, "aa", v, [], [], [], null);
    static PersistenceEntry Service(string name, string cmd, SignatureInfo? sig = null) => new(PersistenceKind.Service, @"HKLM\Services\" + name, name, cmd, cmd.Split(' ')[0], sig);
    static readonly SignatureInfo Ms = new(SignatureStatus.Valid, "Microsoft", null, false);

    static (string, ScanReport) R(ScanKind kind, double daysAgo, TargetResult[]? hits = null, PersistenceEntry[]? start = null, bool cancelled = false, EngineRun[]? runs = null) =>
        ($"{kind}-{daysAgo}", new(Guid.NewGuid(), kind, Now.AddDays(-daysAgo), Now.AddDays(-daysAgo), hits ?? [], runs ?? Both, start ?? [], [], [], new(1, 0, 1), Cancelled: cancelled));

    static PcStatus Status(params (string, ScanReport)[] newestFirst) => ScanHistory.Evaluate(newestFirst, Now, f => f.Path == "gone", Now);

    [Fact]
    public void Status_NarrowerOrBrokenScan_NeverHidesAnEarlierFinding()
    {
        var found = R(ScanKind.Full, 3, [Hit(@"D:\x.exe")]);
        Assert.Equal((PcLevel.Danger, PcAction.ShowFindings, "Full-3"), Pick(Status(R(ScanKind.Flash, 0), R(ScanKind.Quick, 1), found)));
        Assert.Equal(PcLevel.Danger, Status(R(ScanKind.Full, 1, cancelled: true), found).Level);
        Assert.Equal(PcLevel.Danger, Status(R(ScanKind.Full, 1, runs: [Both[0], Both[1] with { Status = EngineStatus.Failed }]), found).Level);
        Assert.Equal(PcLevel.Danger, Status(R(ScanKind.Quick, 0), R(ScanKind.Flash, 1, [Hit(@"D:\x.exe")])).Level);

        Assert.Equal(PcLevel.Ok, Status(R(ScanKind.Full, 1), found).Level);
        Assert.Equal(PcLevel.Ok, Status(R(ScanKind.Quick, 1), R(ScanKind.Quick, 2, [Hit(@"C:\x.exe")])).Level);
        Assert.Equal(PcLevel.Ok, Status(R(ScanKind.Full, 1, [Hit("gone")])).Level);
        static (PcLevel, PcAction, string?) Pick(PcStatus s) => (s.Level, s.Action, s.ReportPath);
    }

    [Fact]
    public void Status_FindingOnADriveThatIsNotConnected_IsNoDanger_AndComesLast()
    {
        PcStatus Pick(DateTimeOffset signatures, params (string, ScanReport)[] scans) =>
            ScanHistory.Evaluate(scans, signatures, _ => false, Now, disconnected: f => f.Path.StartsWith("Q:"));
        var usb = R(ScanKind.Custom, 3, [Hit(@"Q:\x.exe")]);
        var s = Pick(Now, R(ScanKind.Quick, 1), usb);
        Assert.Equal((PcLevel.Attention, PcAction.ShowFindings, "Custom-3"), (s.Level, s.Action, s.ReportPath));
        Assert.Contains("takılı olmayan", s.Title);
        Assert.Equal(PcAction.Update, Pick(Now.AddDays(-4), R(ScanKind.Quick, 1), usb).Action);
        Assert.StartsWith("1 tehdit", Pick(Now, R(ScanKind.Quick, 1, [Hit(@"C:\y.exe")]), usb).Title);
        Assert.Equal(PcLevel.Ok, Pick(Now, R(ScanKind.Full, 1), usb).Level);
    }

    [Fact]
    public void Status_FindingWithoutAPath_LastsUntilThatToolRunsAgain()
    {
        EngineRun msrt = new("MSRT", EngineStatus.Ok, [], null, null);
        var found = R(ScanKind.Custom, 3, [Hit("MSRT") with { Detections = [new("MSRT", "MSRT", "EICAR", true)] }]);
        Assert.Equal(PcLevel.Danger, Status(R(ScanKind.Quick, 1), found).Level);
        Assert.Equal(PcLevel.Ok, Status(R(ScanKind.Quick, 1), R(ScanKind.Custom, 2, runs: [msrt]), found).Level);
    }

    [Fact]
    public void Unfinished_NamesTheEngineThatStopped()
    {
        Assert.Null(ScanHistory.Unfinished(R(ScanKind.Quick, 0).Item2));
        EngineRun vt = new("VirusTotal", EngineStatus.Failed, [], null, "kota");
        Assert.Null(ScanHistory.Unfinished(R(ScanKind.Quick, 0, runs: [.. Both, vt]).Item2));
        var broken = R(ScanKind.Quick, 0, runs: [Both[0] with { Status = EngineStatus.Failed }, Both[1], vt]).Item2;
        Assert.StartsWith("ClamAV taramayı tamamlayamadı", ScanHistory.Unfinished(broken));
        Assert.Contains("ClamAV taramayı tamamlayamadı", HtmlReport.Render(broken));
        Assert.StartsWith("YARA ", ScanHistory.Unfinished(R(ScanKind.Quick, 0, runs: [Both[0], Both[1] with { Status = EngineStatus.Skipped }]).Item2));
    }

    [Fact]
    public void Status_SaysWhatToDoNext()
    {
        Assert.Equal(PcAction.QuickScan, Status().Action);
        Assert.Equal(PcAction.QuickScan, Status(R(ScanKind.Flash, 0), R(ScanKind.Quick, 8)).Action); // Flash does not recheck old files
        Assert.Equal(PcAction.FlashScan, Status(R(ScanKind.Flash, 0), R(ScanKind.Quick, 6)).Action);
        Assert.Equal(PcLevel.Attention, Status(R(ScanKind.Quick, 0, [Hit("a", Verdict.Suspicious)])).Level);
        Assert.Equal(PcAction.Update, ScanHistory.Evaluate([R(ScanKind.Quick, 0)], Now.AddDays(-4), _ => false, Now).Action);
    }

    [Fact]
    public void WhatChanged_ReportsRealChangesOnly()
    {
        var before = R(ScanKind.Quick, 1, [Hit(@"C:\old.exe"), Hit(@"C:\still.exe")],
            [Service("CDPUserSvc_b4753", "svchost.exe -k", Ms), Service("App", @"C:\v1\app.exe", Ms), Service("Task", "powershell.exe -a", Ms), Service("Bye", "b.exe", Ms)]);
        PersistenceEntry[] start = [Service("CDPUserSvc_c63dc", "svchost.exe -k", Ms), Service("App", @"C:\v2\app.exe", Ms), Service("Task", "powershell.exe -enc AAAA", Ms), Service("New", "n.exe")];
        var lines = ScanHistory.WhatChanged([before], R(ScanKind.Quick, 0, [Hit(@"C:\still.exe"), Hit(@"C:\new.exe")], start).Item2)!.Value.Lines;
        Assert.Equal(["1 yeni bulgu: new.exe", "1 bulgu artık yok: old.exe", "1 yeni başlangıç öğesi: New — 1 tanesinin geçerli imzası yok",
            "1 başlangıç öğesi artık başka bir komut çalıştırıyor: Task", "1 başlangıç öğesi kaldırılmış: Bye"], lines);

        // A Flash scan did not look at old.exe again, so it must not claim that it is gone.
        Assert.DoesNotContain(ScanHistory.WhatChanged([before], R(ScanKind.Flash, 0, start: start).Item2)!.Value.Lines, l => l.Contains("artık yok"));
        Assert.Equal(["Yeni bulgu veya yeni başlangıç öğesi yok."], ScanHistory.WhatChanged([before], before.Item2)!.Value.Lines);
        Assert.Null(ScanHistory.WhatChanged([], before.Item2));
        Assert.Null(ScanHistory.WhatChanged([before], before.Item2 with { Cancelled = true }));
    }
}
