using VirusScanner.Core.Analysis;

namespace VirusScanner.Core.Tests;

public class HeuristicsTests
{
    static FileFacts Facts(string type = "pe", bool mismatch = false) =>
        new(mismatch ? @"C:\x\a.pdf.exe" : @"C:\x\a.exe", 100, "m", "s1", "s256", type, mismatch, mismatch ? "çift uzantı: a.pdf.exe" : null, [], [], []);
    static PeInfo Pe(double entropy, params string[] susp) =>
        new(true, false, false, null, null, [new PeSection(".text", 1000, entropy, true)], [], susp, new Dictionary<string, string>());
    static readonly SignatureInfo Unsigned = new(SignatureStatus.Unsigned, null, null, false);
    static readonly SignatureInfo Valid = new(SignatureStatus.Valid, "Microsoft Corporation", null, false);

    [Fact]
    public void Heuristics_UnsignedHighEntropySuspiciousImports_Sum3()
    {
        var hits = Heuristics.ForFile(Facts(), Pe(7.5, "VirtualAllocEx", "WriteProcessMemory"), Unsigned, null);
        Assert.Equal(3, hits.Sum(h => h.Points));
        Assert.Contains(hits, h => h.Code == "UNSIGNED_PE");
        Assert.Contains(hits, h => h.Code == "HIGH_ENTROPY");
        Assert.Contains(hits, h => h.Code == "SUSPICIOUS_IMPORTS" && h.Description.Contains("VirtualAllocEx"));
    }

    [Fact]
    public void Heuristics_OneSuspiciousImport_NotCounted()
    {
        var hits = Heuristics.ForFile(Facts(), Pe(5.0, "GetAsyncKeyState"), Valid, null);
        Assert.Empty(hits);
    }

    [Fact]
    public void Heuristics_ExtMismatch_3()
    {
        var hits = Heuristics.ForFile(Facts(mismatch: true), Pe(5.0), Valid, null);
        Assert.Equal(3, hits.Single(h => h.Code == "EXT_MISMATCH").Points);
    }

    [Theory]
    [InlineData("fatura.pdf", 3)]
    [InlineData("fatura.pdf.exe", 3)]
    [InlineData("abc\u202Efdp.exe", 3)]
    [InlineData("cyber_engine_tweaks.asi", 1)]
    [InlineData("7z.sfx", 1)]
    [InlineData("is-ABC.tmp", 1)]
    public void ExtensionHit_IsEnoughOnItsOwn_OnlyForADisguise(string name, int points) =>
        Assert.Equal(points, Heuristics.ExtensionHit(@"C:\x\" + name, "neden").Points);

    [Fact]
    public void Heuristics_PdfActive_And_EncryptedArchive()
    {
        var pdf = new ContainerInfo([], false, false, 1, 1, 0, 0);
        Assert.Equal(2, Heuristics.ForFile(Facts("pdf"), null, null, pdf).Single().Points);
        var zip = new ContainerInfo([new ArchiveEntry("a.exe", 1, true)], true, false, 0, 0, 0, 0);
        Assert.Equal("ENCRYPTED_ARCHIVE", Heuristics.ForFile(Facts("zip"), null, null, zip).Single().Code);
    }

    [Fact]
    public void Autostart_TempUnsigned_3()
    {
        var temp = Path.Combine(Path.GetTempPath(), "x.exe");
        var e = new PersistenceEntry(PersistenceKind.RunKey, @"HKCU\...\Run", "x", temp, temp, Unsigned);
        Assert.Equal(3, Heuristics.ForAutostart(e)!.Points);
        var appdata = new PersistenceEntry(PersistenceKind.RunKey, "r", "y", "", @"C:\Users\Bora\AppData\Roaming\y.exe", Unsigned);
        Assert.NotNull(Heuristics.ForAutostart(appdata));
    }

    [Fact]
    public void FileReport_WithVt_RecomputesVerdict()
    {
        var clean = new FileReport(Facts(), Valid, null, null, [], [new EngineRun("ClamAV", EngineStatus.Ok, [], null, null)], [],
            VtResult.NotFoundFor("s256"), Verdict.Clean, ["Hiçbir motor veya sezgisel kontrol tehdit bulmadı"]);
        var r = FileAnalyzer.WithVt(clean, new VtResult(VtStatus.Found, 9, 0, 70, [], null, null));
        Assert.Equal(Verdict.Malicious, r.Verdict);
        Assert.Equal(["VirusTotal: 9/70 motor zararlı dedi"], r.Reasons);
        Assert.Equal(9, r.Vt!.Malicious);
    }

    [Theory]
    [InlineData("ClamAV", EngineStatus.Skipped, "ClamAV bulunamadı", true)]
    [InlineData("YARA", EngineStatus.Failed, "çöktü", true)]
    [InlineData("ClamAV", EngineStatus.Ok, "tam taranamadı: süre sınırı", true)]
    [InlineData("ClamAV", EngineStatus.Ok, null, false)]
    [InlineData("Arşiv içeriği", EngineStatus.Skipped, "1 dosya tek tek incelenmedi", false)] // the engines still saw the archive itself
    public void FileReport_SaysSo_WhenAnEngineDidNotCheckTheFile(string engine, EngineStatus status, string? error, bool incomplete)
    {
        var draft = new FileReport(Facts(), Valid, null, null, [], [new EngineRun("X", EngineStatus.Ok, [], null, null), new EngineRun(engine, status, [], null, error)], [],
            null, Verdict.Clean, []);
        var r = FileAnalyzer.WithVt(draft, VtResult.NotFoundFor("s256"));
        Assert.Equal(Verdict.Clean, r.Verdict);
        Assert.Equal(incomplete, r.Reasons.Any(x => x.StartsWith(engine + " dosyaya tam bakamadı")));
        Assert.Equal(!incomplete, r.Reasons.Contains("Hiçbir motor veya sezgisel kontrol tehdit bulmadı"));
    }

    [Fact]
    public void Autostart_ProgramFilesSigned_Null()
    {
        var e = new PersistenceEntry(PersistenceKind.RunKey, "r", "x", "", @"C:\Program Files\A\a.exe", Valid);
        Assert.Null(Heuristics.ForAutostart(e));
        var signedTemp = e with { ImagePath = @"C:\Users\Bora\AppData\Local\Temp\a.exe" };
        Assert.Null(Heuristics.ForAutostart(signedTemp));
    }
}
