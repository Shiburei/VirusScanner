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
    public void Msrt_WithoutReturnCode_IsNotReportedAsDone()
    {
        var full = ExternalParsers.ReadLog(Fx("msrt-clean.log"));
        Assert.Equal(EngineStatus.Ok, MsrtScanner.Result(full, false, null).Status);
        Assert.Equal(EngineStatus.TimedOut, MsrtScanner.Result(full, true, null).Status);
        Assert.Equal(EngineStatus.Failed, MsrtScanner.Result("", false, null).Status); // nothing new in the log
        var cut = ExternalParsers.ReadLog(Fx("msrt-detected-real.log"));
        var r = MsrtScanner.Result(cut[..cut.IndexOf("Return code:")], false, null);
        Assert.Equal(EngineStatus.Failed, r.Status);
        Assert.Equal(2, r.Detections.Count); // what it did find still counts
    }

    [Fact]
    public void Msrt_RealDetectionLog_PathsUnderThreatDetected()
    {
        var d = ExternalParsers.Msrt(ExternalParsers.ReadLog(Fx("msrt-detected-real.log")));
        Assert.Equal(2, d.Count);
        Assert.All(d, x => Assert.Equal("Virus:DOS/EICAR_Test_File", x.ThreatName));
        Assert.Contains(d, x => x.Target == @"C:\Users\user\AppData\Local\Temp\vs-e2e\eicar.com");
        Assert.DoesNotContain(d, x => x.Target == "MSRT");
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
    public void HitmanPro_Clean_CookiesIgnored_NoDetections()
    {
        var log = ExternalParsers.ReadLog(Fx("hitmanpro-clean.log"));
        Assert.Contains("Cookies", log);
        Assert.Empty(ExternalParsers.HitmanPro(log));
    }

    [Fact]
    public void HitmanPro_Detected_ParsesNameAndPath()
    {
        var d = Assert.Single(ExternalParsers.HitmanPro(ExternalParsers.ReadLog(Fx("hitmanpro-detected.log"))));
        Assert.Equal(@"C:\Users\user\AppData\Local\Temp\svch0st.exe", d.Target);
        Assert.Equal("Gen:Variant.Zusy.512345 (Bitdefender)", d.ThreatName);
        Assert.Equal("HitmanPro", d.Engine);
    }

    [Fact]
    public void HitmanPro_ThreatCountWithoutSection_FallsBack()
    {
        var log = ExternalParsers.ReadLog(Fx("hitmanpro-clean.log")).Replace("Threats . . . . . . . : 0", "Threats . . . . . . . : 2");
        Assert.Contains("2 tespit", Assert.Single(ExternalParsers.HitmanPro(log)).ThreatName);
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

    [Theory]
    [InlineData("cmd")]     // valid Microsoft signature, wrong vendor for AdwCleaner
    [InlineData("random")]  // unsigned
    public async Task Scanner_WrongOrMissingSignature_RefusesToRun(string kind)
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        var exe = Path.Combine(p.Engines, "adwcleaner.exe");
        if (kind == "cmd") File.Copy(@"C:\Windows\System32\cmd.exe", exe);
        else File.WriteAllBytes(exe, [(byte)'M', (byte)'Z', 1, 2, 3]);
        var s = ExternalScanners.All.Single(x => x.Name == "AdwCleaner");
        var r = await s.RunAsync(p, ScanKind.Quick, CancellationToken.None);
        Assert.Equal(EngineStatus.Failed, r.Status);
        Assert.Contains("imza", r.Error);
    }

    [Fact]
    public async Task Msrt_SignedOtherMicrosoftTool_RefusesToRun()
    {
        var other = TestUtil.FindEmbeddedMicrosoftSignedExe();
        if (other is null) Assert.Skip("Gömülü Microsoft imzalı exe bulunamadı");
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        File.Copy(other, Path.Combine(p.Engines, "Windows-KB890830-x64-latest.exe"));
        var r = await ExternalScanners.All.Single(x => x.Name == "MSRT").RunAsync(p, ScanKind.Quick, CancellationToken.None);
        Assert.Equal(EngineStatus.Failed, r.Status);
        Assert.Contains("MSRT değil", r.Error);
    }

    [Theory]
    [InlineData(ScanKind.Quick, "/Q /N")]
    [InlineData(ScanKind.Custom, "/Q /N")]   // MSRT cannot target a folder; a custom scan must not trigger a multi-hour full scan
    [InlineData(ScanKind.Full, "/Q /F /N")]
    public void Msrt_Arguments_PerProfile(ScanKind kind, string expected) =>
        Assert.Equal(expected, string.Join(' ', ExternalScanners.MsrtArgs(kind)));

    [Fact]
    public void ChildProcessJob_ContainsAddedProcess()
    {
        using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("ping.exe", "-n 30 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        try
        {
            ChildProcessJob.Add(proc);
            Assert.True(ChildProcessJob.Contains(proc));
        }
        finally { proc.Kill(); }
    }

    [Fact]
    public async Task ProcessRunner_PutsChildInJob()
    {
        var r = await ProcessRunner.RunAsync("cmd.exe", ["/c", "echo x"], TimeSpan.FromSeconds(10), CancellationToken.None);
        Assert.True(r.InJob);
    }

    /// <summary>MSRT does its work in a child process (MRT.exe), so the priority has to reach the children too.</summary>
    [Fact]
    public async Task ProcessRunner_RunsScannerAndItsChildrenAtIdlePriority()
    {
        // ping gives the job time to hold cmd before cmd starts the child
        var r = await ProcessRunner.RunAsync("cmd.exe", ["/c", "ping -n 2 127.0.0.1 >nul & powershell -NoProfile -Command (Get-Process -Id $PID).PriorityClass"],
            TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.Equal("Idle", r.StdOut.Trim());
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
