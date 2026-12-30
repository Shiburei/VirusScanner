using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Tests;

public class YaraEngineTests
{
    const string EicarRule = "rule eicar_test { strings: $a = \"EICAR-STANDARD-ANTIVIRUS-TEST-FILE\" condition: $a }";

    static async Task<YaraEngine> Engine(TempDir t)
    {
        File.WriteAllText(t.File("r.yar"), EicarRule);
        var compiled = await YaraEngine.CompileAsync(EngineLocator.YaracExe()!, [t.File("r.yar")], t.File("r.yarc"), CancellationToken.None);
        return new YaraEngine(EngineLocator.YaraExe()!, compiled);
    }

    [Fact]
    public void ParseOutput_SplitsRuleAndPathWithSpaces()
    {
        var d = Assert.Single(YaraEngine.ParseOutput("Mal_Rule C:\\a b\\c.exe\r\n\r\n"));
        Assert.Equal("Mal_Rule", d.ThreatName);
        Assert.Equal(@"C:\a b\c.exe", d.Target);
        Assert.False(d.IsDefinitive);
        Assert.Equal("YARA", d.Engine);
    }

    [Fact, Trait("Category", "Integration")]
    public async Task Compile_And_Scan_Eicar()
    {
        using var t = TestUtil.TempDir();
        var e = await Engine(t);
        var f = TestUtil.WriteEicar(t.Path);
        var d = Assert.Single(await e.ScanFilesAsync([f, @"C:\Windows\System32\cmd.exe"], CancellationToken.None));
        Assert.Equal("eicar_test", d.ThreatName);
        Assert.Equal(f, d.Target);
    }

    [Fact, Trait("Category", "Integration")]
    public async Task Yara_TurkishPath()
    {
        using var t = TestUtil.TempDir();
        var e = await Engine(t);
        var f = TestUtil.WriteEicar(Path.Combine(t.Path, "Şüpheli Klasör ğüı"), "ö ç.com");
        var d = Assert.Single(await e.ScanFilesAsync([f], CancellationToken.None));
        Assert.Equal(f, d.Target);
    }

    [Fact, Trait("Category", "Integration")]
    public async Task LongPath_IsScanned_AndReportedWithoutPrefix()
    {
        using var t = TestUtil.TempDir();
        var e = await Engine(t);
        var f = TestUtil.WriteEicar(Path.Combine(t.Path, new string('u', 120), new string('v', 120)), "uzun ş.com");
        Assert.True(f.Length > 260);
        var d = Assert.Single(await e.ScanFilesAsync([f], CancellationToken.None));
        Assert.Equal(f, d.Target);
    }

    [Fact, Trait("Category", "Integration")]
    public async Task LockedFile_IsReportedAsIncomplete_AndTheOthersAreStillScanned()
    {
        using var t = TestUtil.TempDir();
        var e = await Engine(t);
        var found = TestUtil.WriteEicar(t.Path);
        // YARA's error output loses non-ASCII letters, so the real name has to be found again.
        string[] locked = [TestUtil.WriteEicar(t.Path, "kilitli ş ü.com"), TestUtil.WriteEicar(t.Path, "日本😀.com")];
        var holds = locked.Select(f => new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.None)).ToList();
        try
        {
            var incomplete = new List<IncompleteScan>();
            var d = Assert.Single(await e.ScanFilesAsync([found, .. locked], CancellationToken.None, incomplete.Add));
            Assert.Equal(found, d.Target);
            Assert.Equal(locked.Order(), incomplete.Select(i => i.Path).Order());
            Assert.All(incomplete, i => Assert.False(i.HitLimit));
        }
        finally { holds.ForEach(h => h.Dispose()); }
    }

    [Fact, Trait("Category", "Integration")]
    public async Task CorruptCompiledRules_Throws()
    {
        using var t = TestUtil.TempDir();
        File.WriteAllText(t.File("bad.yarc"), "not compiled rules");
        var e = new YaraEngine(EngineLocator.YaraExe()!, t.File("bad.yarc"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => e.ScanFilesAsync([@"C:\Windows\System32\cmd.exe"], CancellationToken.None));
    }

    [Fact, Trait("Category", "Integration")]
    public async Task ManyFiles_Batches()
    {
        using var t = TestUtil.TempDir();
        var e = await Engine(t);
        var files = Enumerable.Range(0, 1200).Select(i => { var p = t.File($"c{i}.txt"); File.WriteAllText(p, "temiz"); return p; }).ToList();
        files.Add(TestUtil.WriteEicar(t.Path));
        Assert.Single(await e.ScanFilesAsync(files, CancellationToken.None));
    }
}
