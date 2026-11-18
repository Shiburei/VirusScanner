using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Tests;

public class ExternalParsersTests
{
    static string Fx(string n) => Path.Combine(AppContext.BaseDirectory, "Fixtures", n);

    [Fact]
    public void Msrt_Clean_NoDetections() => Assert.Empty(ExternalParsers.Msrt(ExternalParsers.ReadLog(Fx("msrt-clean.log"))));

    [Fact]
    public void Msrt_Detected_ParsesNameAndPath()
    {
        var d = ExternalParsers.Msrt(ExternalParsers.ReadLog(Fx("msrt-detected.log")));
        Assert.Equal(2, d.Count);
        Assert.Equal("Trojan:Win32/Wacatac.B!ml", d[0].ThreatName);
        Assert.Equal(@"C:\Users\Public\Downloads\invoice.exe", d[0].Target);
        Assert.Equal(@"C:\ProgramData\Tool\x.dll", d[1].Target);
        Assert.All(d, x => { Assert.Equal("MSRT", x.Engine); Assert.True(x.IsDefinitive); });
    }

    [Fact]
    public void ReadLog_DecodesUtf16WithoutBom() => Assert.Contains("No infection found.", ExternalParsers.ReadLog(Fx("msrt-clean.log")));

    [Fact]
    public void AdwCleaner_Clean_NoDetections() => Assert.Empty(ExternalParsers.AdwCleaner(File.ReadAllText(Fx("adwcleaner-clean.txt"))));

    [Fact]
    public void AdwCleaner_Detected_ParsesNameAndPath()
    {
        var d = ExternalParsers.AdwCleaner(File.ReadAllText(Fx("adwcleaner-detected.txt")));
        Assert.Equal(3, d.Count);
        Assert.Contains(d, x => x.ThreatName == "PUP.Optional.Legacy" && x.Target == @"C:\Users\Bora\AppData\Local\Temp\setup_helper.exe");
        Assert.Contains(d, x => x.ThreatName == "Adware.Elex" && x.Target == @"C:\Program Files (x86)\Elex\elex.dll");
        Assert.Contains(d, x => x.ThreatName == "PUP.Optional.Conduit" && x.Target == @"HKCU\Software\Conduit");
    }

    [Fact]
    public void AdwCleaner_CountWithoutParsableLines_FallsBackToSummary()
    {
        var log = File.ReadAllText(Fx("adwcleaner-clean.txt")).Replace("# Detected: 0", "# Detected: 2");
        var d = Assert.Single(ExternalParsers.AdwCleaner(log));
        Assert.Contains("2 tespit", d.ThreatName);
    }
}

public class ExternalScannersTests
{
    [Fact]
    public async Task Scanner_Unavailable_IsSkipped()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        foreach (var s in ExternalScanners.All)
        {
            Assert.False(s.IsAvailable(p));
            var r = await s.RunAsync(p, ScanKind.Quick, CancellationToken.None);
            Assert.Equal(EngineStatus.Skipped, r.Status);
        }
    }

    [Fact]
    public void CopyUserScanners_CopiesAndNeverTouchesSource()
    {
        using var t = TestUtil.TempDir();
        var src = Directory.CreateDirectory(t.File("src")).FullName;
        File.WriteAllText(Path.Combine(src, "adwcleaner.exe"), "v1");
        var p = new AppPaths(t.File("app"));
        EngineSetup.CopyUserScanners(p, src);
        Assert.Equal("v1", File.ReadAllText(Path.Combine(p.Engines, "adwcleaner.exe")));
        File.SetLastWriteTimeUtc(Path.Combine(p.Engines, "adwcleaner.exe"), DateTime.UtcNow.AddDays(1));
        File.WriteAllText(Path.Combine(src, "adwcleaner.exe"), "older");
        File.SetLastWriteTimeUtc(Path.Combine(src, "adwcleaner.exe"), DateTime.UtcNow.AddDays(-1));
        EngineSetup.CopyUserScanners(p, src);
        Assert.Equal("v1", File.ReadAllText(Path.Combine(p.Engines, "adwcleaner.exe")));
        Assert.Equal("older", File.ReadAllText(Path.Combine(src, "adwcleaner.exe")));
    }
}
