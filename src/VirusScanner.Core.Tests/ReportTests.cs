using VirusScanner.Core.Reports;

namespace VirusScanner.Core.Tests;

public class ReportTests
{
    static ScanReport Report(DateTimeOffset at, IReadOnlyList<TargetResult>? results = null, IReadOnlyList<PersistenceEntry>? pers = null) =>
        new(Guid.NewGuid(), ScanKind.Quick, at, at.AddMinutes(5), results ?? [], [], pers ?? [], [], [], new ScanStats(10, 0, 10));

    static TargetResult Threat(string path, string name) =>
        new(path, "aa", Verdict.Malicious, [$"ClamAV: {name}"], [new Detection("ClamAV", path, name, true)], [], null);

    static PersistenceEntry Run(string name) =>
        new(PersistenceKind.RunKey, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", name, "x.exe", null, null);

    [Fact]
    public void Save_WritesJsonAndHtml_ListNewestFirst()
    {
        using var t = TestUtil.TempDir();
        var store = new ReportStore(new AppPaths(t.Path));
        var older = store.Save(Report(DateTimeOffset.Now.AddHours(-2)));
        var newer = store.Save(Report(DateTimeOffset.Now, [Threat(@"C:\a.exe", "X")]));
        Assert.True(File.Exists(Path.ChangeExtension(newer, ".html")));
        var list = store.List();
        Assert.Equal([newer, older], list.Select(x => x.JsonPath));
        Assert.Equal(1, list[0].ThreatCount);
        var back = store.Load(newer);
        Assert.Equal(@"C:\a.exe", back.Results.Single().Path);
    }

    [Fact]
    public void Save_FileReport_RoundTrips()
    {
        using var t = TestUtil.TempDir();
        var store = new ReportStore(new AppPaths(t.Path));
        var pe = Core.Analysis.PeAnalyzer.Analyze(@"C:\Windows\System32\cmd.exe")!;
        var facts = Core.Analysis.FileFacts.Compute(@"C:\Windows\System32\cmd.exe");
        var fr = new Core.Analysis.FileReport(facts, new SignatureInfo(SignatureStatus.Valid, "Microsoft", null, true), pe, null, [], [],
            [], VtResult.NotFoundFor(facts.Sha256), Verdict.Clean, ["ok"]);
        var r = Report(DateTimeOffset.Now) with { Kind = ScanKind.File, File = fr };
        var back = store.Load(store.Save(r));
        Assert.Equal(facts.Sha256, back.File!.Facts.Sha256);
        Assert.Equal(pe.Sections.Count, back.File.Pe!.Sections.Count);
        Assert.Equal(pe.VersionInfo.Count, back.File.Pe.VersionInfo.Count);
    }

    [Fact]
    public void Html_EncodesPaths()
    {
        var html = HtmlReport.Render(Report(DateTimeOffset.Now, [Threat(@"C:\<script>.exe", "X")]));
        Assert.Contains("&lt;script&gt;", html);
        Assert.DoesNotContain("<script>.exe", html);
    }

    [Fact]
    public void Html_ContainsVerdictReasons()
    {
        var html = HtmlReport.Render(Report(DateTimeOffset.Now, [Threat(@"C:\a.exe", "Eicar-Test-Signature")]));
        Assert.Contains("ClamAV: Eicar-Test-Signature", html);
        Assert.Contains("Zararlı", html);
    }

    [Fact]
    public void Diff_NewPersistence_Detected()
    {
        var a = Report(DateTimeOffset.Now.AddDays(-1), pers: [Run("OneDrive")]);
        var b = Report(DateTimeOffset.Now, pers: [Run("OneDrive"), Run("Updater")]);
        var d = ReportDiff.Compare(a, b);
        Assert.Equal("Updater", Assert.Single(d.NewPersistence).Name);
        Assert.Empty(d.RemovedPersistence);
    }

    [Fact]
    public void Diff_ResolvedThreat_Detected()
    {
        var a = Report(DateTimeOffset.Now.AddDays(-1), [Threat(@"C:\A.exe", "X"), Threat(@"C:\b.exe", "Y")]);
        var b = Report(DateTimeOffset.Now, [Threat(@"c:\a.EXE", "X")]);
        var d = ReportDiff.Compare(a, b);
        Assert.Equal(@"C:\b.exe", Assert.Single(d.ResolvedThreats).Path);
        Assert.Empty(d.NewThreats);
    }

    [Fact]
    public void Labels_EveryValueShownToTheUser_IsTurkish()
    {
        foreach (var v in Enum.GetValues<PersistenceKind>().Cast<object>().Concat(Enum.GetValues<SignatureStatus>().Cast<object>()).Concat(Enum.GetValues<EngineStatus>().Cast<object>()))
            Assert.NotEqual(v.ToString(), Labels.Text(v));
        Assert.Equal("", Labels.Text(null)); // a startup item without a signature check
    }

    [Fact]
    public void Cause_TheStrongestReasonNamesTheGroup()
    {
        static TargetResult T(Detection[] d, string[] codes, int vt = 0) => new("x", "aa", Verdict.Suspicious, [], d, [.. codes.Select(c => new HeuristicHit(c, 3, ""))], new(VtStatus.Found, vt, 0, 70, [], null, null));
        Detection yara = new("YARA", "x", "R", false), clam = new("ClamAV", "x", "V", true);
        Assert.Equal("Antivirüs tespiti", Labels.Cause(T([yara, clam], ["EXT_MISMATCH"], 9)));
        Assert.Equal("VirusTotal'da zararlı diyen motor var", Labels.Cause(T([yara], [], 1)));
        Assert.Equal("YARA kuralına benziyor", Labels.Cause(T([yara], ["EXT_MISMATCH"])));
        Assert.Equal("Uzantısı içeriğiyle uyuşmuyor", Labels.Cause(T([], ["UNSIGNED_PE", "EXT_MISMATCH"])));
        Assert.Equal("Şüpheli dosya yapısı", Labels.Cause(T([], ["UNSIGNED_PE", "HIGH_ENTROPY"])));
    }

    [Fact]
    public void List_SaysHowLongItTook_AndWhetherTheScanWasComplete()
    {
        using var t = TestUtil.TempDir();
        var store = new ReportStore(new AppPaths(t.Path));
        EngineRun clam = new("ClamAV", EngineStatus.Failed, [], null, "x");
        store.Save(Report(DateTimeOffset.Now));
        store.Save(Report(DateTimeOffset.Now.AddHours(-1)) with { EngineRuns = [clam] });
        store.Save(Report(DateTimeOffset.Now.AddHours(-2)) with { EngineRuns = [clam], Cancelled = true });
        store.Save(Report(DateTimeOffset.Now.AddHours(-3)) with { Unreadable = [@"C:\a.jar: ClamAV tam tarayamadı, 30 saniyelik süre sınırı doldu", @"C:\b.txt: erişim engellendi"] });
        var list = store.List();
        Assert.Equal(["Tamamlandı", "ClamAV eksik", "İptal edildi · ClamAV eksik", "Tamamlandı · 1 dosya yarım tarandı"], list.Select(x => x.State));
        Assert.Equal((TimeSpan.FromMinutes(5), 10), (list[0].Duration, list[0].FilesScanned));
    }
}
