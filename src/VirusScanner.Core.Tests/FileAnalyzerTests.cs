using System.IO.Compression;
using VirusScanner.Core.Analysis;
using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Tests;

[Trait("Category", "Integration")]
public class FileAnalyzerTests(ClamFixture fx) : IClassFixture<ClamFixture>
{
    FileAnalyzer Analyzer() => new([fx.Engine], vt: null);

    [Fact]
    public async Task Analyze_Eicar_Malicious()
    {
        using var t = TestUtil.TempDir();
        var r = await Analyzer().AnalyzeAsync(TestUtil.WriteEicar(t.Path), CancellationToken.None);
        Assert.Equal(Verdict.Malicious, r.Verdict);
        Assert.Contains(r.Reasons, x => x.StartsWith("ClamAV: "));
        Assert.Equal(VtStatus.Disabled, r.Vt!.Status);
    }

    [Fact]
    public async Task Analyze_ZipWithEicar_InnerMalicious()
    {
        using var t = TestUtil.TempDir();
        var zip = t.File("paket.zip");
        using (var z = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            using var w = new StreamWriter(z.CreateEntry("ic/test.com").Open());
            w.Write(TestUtil.EicarText);
        }
        var r = await Analyzer().AnalyzeAsync(zip, CancellationToken.None);
        Assert.Equal(Verdict.Malicious, r.Verdict);
        Assert.Contains(r.Reasons, x => x.Contains("Arşiv içinde: test.com"));
        var inner = Assert.Single(r.InnerFiles);
        Assert.Equal($"{zip} > test.com", inner.Path);
    }

    [Fact]
    public async Task Analyze_Cmd_Clean()
    {
        var r = await Analyzer().AnalyzeAsync(@"C:\Windows\System32\cmd.exe", CancellationToken.None);
        Assert.Equal(SignatureStatus.Valid, r.Signature!.Status);
        Assert.Equal(Verdict.Clean, r.Verdict);
        Assert.NotNull(r.Pe);
    }

    [Fact]
    public async Task Analyze_ZipWithBadNamesAndABigEntry_StillFindsTheThreat_AndListsWhatWasSkipped()
    {
        using var t = TestUtil.TempDir();
        var zip = t.File("paket.zip");
        using (var z = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            using (var w = new StreamWriter(z.CreateEntry("a|b?.com").Open())) w.Write(TestUtil.EicarText);
            using (var big = z.CreateEntry("big.bin").Open()) big.Write(new byte[50_000_001]);
        }
        var r = await Analyzer().AnalyzeAsync(zip, CancellationToken.None);
        Assert.Equal(Verdict.Malicious, r.Verdict);
        Assert.Equal($"{zip} > a|b?.com", Assert.Single(r.InnerFiles).Path);
        Assert.Contains("big.bin (50 MB üstü)", Assert.Single(r.Engines, e => e.Engine == "Arşiv içeriği").Error);
    }
}
