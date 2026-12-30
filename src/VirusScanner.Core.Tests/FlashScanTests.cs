using VirusScanner.Core.Engines;
using VirusScanner.Core.Scanning;

namespace VirusScanner.Core.Tests;

public class FlashScanTests
{
    static readonly IProgress<ScanProgress> NoProgress = new SyncProgress<ScanProgress>(_ => { });

    [Fact]
    public void ChangedFiles_SeesNewRenamedAndBackdated_NotOldOnes()
    {
        using var t = TestUtil.TempDir();
        var sub = Directory.CreateDirectory(t.File("alt klasör")).FullName;
        foreach (var f in new[] { "old.exe", "rename.txt", "backdated.exe" }) File.WriteAllText(Path.Combine(sub, f), "x");
        Thread.Sleep(50);
        var since = DateTimeOffset.Now;
        Thread.Sleep(50);
        File.Move(Path.Combine(sub, "rename.txt"), Path.Combine(sub, "renamed.exe"));
        File.WriteAllText(Path.Combine(sub, "backdated.exe"), "new content");
        File.SetCreationTime(Path.Combine(sub, "backdated.exe"), new DateTime(2020, 1, 1));
        File.SetLastWriteTime(Path.Combine(sub, "backdated.exe"), new DateTime(2020, 1, 1));
        File.WriteAllText(Path.Combine(sub, "çğş.exe"), "x");
        for (int i = 0; i < 1500; i++) File.WriteAllText(Path.Combine(t.Path, $"a-long-file-name-that-fills-the-buffer-{i:0000}.txt"), ""); // more than one buffer

        var found = ChangedFiles.Since(since, [t.Path], _ => true, CancellationToken.None);
        Assert.Equal(["backdated.exe", "renamed.exe", "çğş.exe"], found.Select(Path.GetFileName).Where(f => f!.EndsWith(".exe")).Order(StringComparer.Ordinal));
        Assert.Equal(1503, found.Count);
        Assert.All(found, f => Assert.True(File.Exists(f)));
    }

    [Fact]
    public void FlashFilter_DataFilesCountOnlyOutsideWindowsAppDataAndTheAppItself()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var f = ScanTargets.FlashFilter([Path.Combine(local, "Ext")], @"C:\Tools\VirusScanner");
        Assert.True(f(@"C:\Users\x\Desktop\fatura.pdf"));
        Assert.True(f(Path.Combine(Path.GetTempPath(), "a.txt"))); // Temp lies inside AppData but is scanned in full
        Assert.True(f(Path.Combine(local, "Ext", "manifest.json")));
        Assert.True(f(Path.Combine(local, "a.dll")));
        Assert.True(f(@"C:\Tools\VirusScanner\engines\evil.exe"));
        Assert.False(f(Path.Combine(local, "cache.db")));
        Assert.False(f(@"C:\Windows\Logs\a.log"));
        Assert.False(f(@"C:\Tools\VirusScanner\rules\compiled.yarc"));
    }

    [Fact]
    public async Task Flash_ScansOnlyChanges_AndOnlyACompleteScanMovesTheBaseline()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        var baseline = Path.Combine(p.Data, "flash-baseline.json");
        File.WriteAllText(Path.Combine(root, "old.exe"), "old");
        Thread.Sleep(50);
        JsonStore.Save(baseline, DateTimeOffset.UtcNow);
        Thread.Sleep(50);
        File.WriteAllText(Path.Combine(root, "bad-new.exe"), "new");

        async Task<(List<string?> Seen, ScanReport Report)> Scan(string[] engines, IReadOnlyList<string>? missing = null)
        {
            var e = new FakeEngine();
            var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([e], missing ?? [])), [], null, () => [], () => []) { FlashRoots = [root] };
            var r = await s.RunAsync(new(ScanKind.Flash, null, engines.ToHashSet()), NoProgress, new PauseGate(), CancellationToken.None);
            return (e.Seen.Select(Path.GetFileName).ToList(), r);
        }

        foreach (var (engines, missing) in new[] { (new[] { "ClamAV" }, Array.Empty<string>()), (["ClamAV", "YARA"], ["YARA bulunamadı"]), (["ClamAV", "YARA"], []) })
        {
            var (seen, report) = await Scan(engines, missing);
            Assert.Equal(["bad-new.exe"], seen); // still there after the two partial scans
            Assert.Equal(ScanKind.Flash, report.Kind);
            Assert.Equal(Verdict.Malicious, Assert.Single(report.Results).Verdict);
        }
        Assert.Empty((await Scan(["ClamAV", "YARA"])).Seen);
    }

    [Fact]
    public async Task Flash_LooksAgainAtFilesTheLastScanDidNotFinish_UntilItDoes()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        JsonStore.Save(Path.Combine(p.Data, "flash-baseline.json"), DateTimeOffset.UtcNow);
        Thread.Sleep(50);
        foreach (var f in new[] { "limit.exe", "locked.exe", "ok.exe" }) File.WriteAllText(Path.Combine(root, f), f);

        async Task<IEnumerable<string?>> Scan(string[] engines)
        {
            var e = new FakeEngine();
            var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([e], [])), [], null, () => [], () => []) { FlashRoots = [root] };
            await s.RunAsync(new(ScanKind.Flash, null, engines.ToHashSet()), NoProgress, new PauseGate(), CancellationToken.None);
            return e.Seen.Select(Path.GetFileName).Order();
        }

        string[] both = ["ClamAV", "YARA"];
        using (new FileStream(Path.Combine(root, "locked.exe"), FileMode.Open, FileAccess.Read, FileShare.None))
            Assert.Equal(["limit.exe", "ok.exe"], await Scan(both));
        Assert.Equal(["limit.exe", "locked.exe"], await Scan(["ClamAV"])); // one engine only, so both stay on the list
        Assert.Equal(["limit.exe", "locked.exe"], await Scan(both));
        Assert.Equal(["limit.exe"], await Scan(both));
    }

    [Fact]
    public async Task Flash_WhenTheLeftOverListCannotBeRead_StillScans_AndKeepsItForTheNextTime()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        var old = Path.Combine(root, "old.exe");
        File.WriteAllText(old, "x");
        Thread.Sleep(50);
        var (baseline, leftOver) = (Path.Combine(p.Data, "flash-baseline.json"), Path.Combine(p.Data, "flash-leftover.json"));
        JsonStore.Save(baseline, DateTimeOffset.UtcNow);
        JsonStore.Save(leftOver, new List<string> { old });

        async Task<List<string>> Scan()
        {
            var e = new FakeEngine();
            var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([e], [])), [], null, () => [], () => []) { FlashRoots = [root] };
            await s.RunAsync(new(ScanKind.Flash, null, new HashSet<string> { "ClamAV", "YARA" }), NoProgress, new PauseGate(), CancellationToken.None);
            return e.Seen;
        }

        var before = File.ReadAllText(baseline);
        // Others may replace the file but not read it, so a scan that overwrites the list is noticed.
        using (new FileStream(leftOver, FileMode.Open, FileAccess.Read, FileShare.Delete)) Assert.Empty(await Scan());
        Assert.Equal(before, File.ReadAllText(baseline));
        Assert.Equal([old], await Scan());
    }

    [Fact]
    public async Task Flash_WithoutBaseline_RunsAsQuick_AndACancelledScanSetsNone()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var baseline = Path.Combine(p.Data, "flash-baseline.json");
        using var cts = new CancellationTokenSource();
        ScanKind? started = null;
        // Cancelled at once: a real Quick scan would walk this PC's own folders.
        var s = new SystemScanner(p, new Exclusions(p), (r, _) => { started = r.Kind; cts.Cancel(); return Task.FromResult(new FileEngineSet([], [])); }, [], null, () => [], () => []);
        var report = await s.RunAsync(new(ScanKind.Flash, null, new HashSet<string> { "ClamAV", "YARA" }), NoProgress, new PauseGate(), cts.Token);
        Assert.Equal((ScanKind.Quick, ScanKind.Quick, true), (started, report.Kind, report.Cancelled));
        Assert.Contains(report.EngineRuns, e => e.Engine == "Şimşek tarama" && e.Status == EngineStatus.Skipped);
        Assert.False(File.Exists(baseline)); // a cancelled scan saw too little to count
    }

    [Fact]
    public async Task OwnRules_AreSkipped_ButAProgramInTheRulesFolderIsNot()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        Directory.CreateDirectory(p.Rules);
        foreach (var f in new[] { "compiled.yarc", "core.YAR", "bad.exe" }) File.WriteAllText(Path.Combine(p.Rules, f), "x");
        File.WriteAllText(t.File("other.yar"), "x");
        var e = new FakeEngine();
        var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([e], [])), [], null, () => [], () => []);
        await s.RunAsync(new(ScanKind.Custom, t.Path, new HashSet<string>()), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Equal(["bad.exe", "other.yar"], e.Seen.Select(Path.GetFileName).Order());
    }

    [Fact]
    public async Task SignedProgramNamedAsADocument_IsNotSuspicious()
    {
        if (TestUtil.FindEmbeddedMicrosoftSignedExe() is not { } signed) return;
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.Copy(signed, Path.Combine(root, "signed.txt"));
        File.WriteAllBytes(Path.Combine(root, "unsigned.txt"), [(byte)'M', (byte)'Z', 0, 0, 1, 2, 3]);
        var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([new FakeEngine()], [])), [], null, () => [], () => []);
        var r = await s.RunAsync(new(ScanKind.Custom, root, new HashSet<string>()), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.EndsWith("unsigned.txt", Assert.Single(r.Results).Path);
    }
}
