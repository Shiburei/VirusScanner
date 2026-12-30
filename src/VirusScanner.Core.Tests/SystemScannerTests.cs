using System.Diagnostics;
using VirusScanner.Core.Engines;
using VirusScanner.Core.Scanning;

namespace VirusScanner.Core.Tests;

sealed class SyncProgress<T>(Action<T> a) : IProgress<T> { public void Report(T v) => a(v); }

sealed class FakeEngine(Action<IReadOnlyList<string>>? onCall = null) : IFileEngine
{
    public List<string> Seen { get; } = [];
    public string Name { get; init; } = "Fake";
    public bool RemembersClean { get; init; }
    public Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct, Action<IncompleteScan>? onIncomplete = null)
    {
        foreach (var f in paths.Where(p => Path.GetFileName(p).StartsWith("limit"))) onIncomplete?.Invoke(new(f, "sınır", true));
        lock (Seen) Seen.AddRange(paths);
        onCall?.Invoke(paths);
        IReadOnlyList<Detection> d = paths.Where(p => Path.GetFileName(p).StartsWith("bad")).Select(p => new Detection("Fake", p, "Test.Bad", true))
            .Concat(paths.Where(p => Path.GetFileName(p).StartsWith("sus")).Select(p => new Detection("Fake", p, "Rule.Sus", false))).ToList();
        return Task.FromResult(d);
    }
}

sealed class ThrowingEngine(Exception ex) : IFileEngine
{
    public string Name => "Throwing";
    public Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct, Action<IncompleteScan>? onIncomplete = null) => throw ex;
}

sealed class CountingVt(VtResult result) : IVtLookup
{
    public int Calls;
    public Task<VtResult> LookupAsync(string sha256, CancellationToken ct) { Interlocked.Increment(ref Calls); return Task.FromResult(result); }
}

public class SystemScannerReviewFixTests
{
    static readonly IProgress<ScanProgress> NoProgress = new SyncProgress<ScanProgress>(_ => { });
    static ScanRequest Custom(string root) => new(ScanKind.Custom, root, new HashSet<string> { "ClamAV" });

    static SystemScanner Scanner(AppPaths p, IReadOnlyList<IFileEngine> engines, IVtLookup? vt = null) =>
        new(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet(engines, [])), [], vt, () => [], () => []);

    [Theory]
    [InlineData(typeof(TimeoutException))]
    [InlineData(typeof(System.Net.Sockets.SocketException))]
    [InlineData(typeof(InvalidOperationException))]
    public async Task EngineCrash_MarksEngineFailed_ScanContinues(Type exType)
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllText(Path.Combine(root, "bad1.exe"), "x");
        var report = await Scanner(p, [new ThrowingEngine((Exception)Activator.CreateInstance(exType)!), new FakeEngine()])
            .RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Contains(report.EngineRuns, r => r.Engine == "Throwing" && r.Status == EngineStatus.Failed);
        Assert.Single(report.Results, r => r.Verdict == Verdict.Malicious);
    }

    [Fact]
    public async Task EngineThatDies_WhileFilesAreTriedOneByOne_IsMarkedFailed_ScanContinues()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllText(Path.Combine(root, "bad1.exe"), "x");
        File.WriteAllText(Path.Combine(root, "b.exe"), "y");
        var dies = new FakeEngine(files => throw (files.Count > 1 ? new IOException("toplu") : new InvalidOperationException("motor öldü"))) { Name = "Dies" };
        var report = await Scanner(p, [dies, new FakeEngine()]).RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Equal((EngineStatus.Failed, "motor öldü"), Assert.Single(report.EngineRuns, r => r.Engine == "Dies") is var run ? (run.Status, run.Error) : default);
        Assert.Single(report.Results, r => r.Verdict == Verdict.Malicious);
    }

    [Fact]
    public async Task UnlistableFolder_IsReported_AndTheRestIsStillScanned()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        string Sub(string name) => Directory.CreateDirectory(Path.Combine(root, name)).FullName;
        var broken = Sub("a-bozuk");
        var gone = Sub("b-silindi");
        File.WriteAllText(Path.Combine(root, "bad1.exe"), "x");
        File.WriteAllText(Path.Combine(Sub("c"), "bad2.exe"), "y");
        var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([new FakeEngine()], [])), [], null, () => [], () => [])
        {
            ListDir = d => d == broken ? throw new IOException("veri hatası") : d == gone ? throw new DirectoryNotFoundException()
                : new DirectoryInfo(d).EnumerateFileSystemInfos().Select(i => (i.FullName, i is DirectoryInfo)),
        };
        var report = await s.RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Equal(["bad1.exe", "bad2.exe"], report.Results.Select(r => Path.GetFileName(r.Path)).Order());
        Assert.StartsWith(broken + ": klasör listelenemedi", Assert.Single(report.Unreadable));
    }

    [Fact]
    public async Task TwoUnfinishedEngines_KeepBothMessages_ButCountOneFile()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllText(Path.Combine(root, "limit.exe"), "x");
        var report = await Scanner(p, [new FakeEngine(), new FakeEngine { Name = "Fake2" }]).RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Equal(2, report.Unreadable.Count); // one must not replace the other: "retry" looks for ClamAV's
        Assert.Equal(1, Rescan.CountUnfinished(report));
    }

    [Fact]
    public async Task VtQuotaExhausted_StopsAfterFirst_AndIsReported()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        for (int i = 0; i < 3; i++) File.WriteAllText(Path.Combine(root, $"sus{i}.exe"), $"x{i}");
        var vt = new CountingVt(VtResult.Unavailable("VirusTotal kotası doldu"));
        var report = await Scanner(p, [new FakeEngine()], vt).RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Equal(1, vt.Calls);
        Assert.Contains(report.EngineRuns, r => r.Engine == "VirusTotal" && r.Status == EngineStatus.Failed && r.Error!.Contains("kota"));
    }

    [Theory]
    [InlineData(true, 3, EngineStatus.Ok)]
    [InlineData(false, 0, EngineStatus.Skipped)]
    public async Task Vt_AsksUserOnce_AndFollowsTheAnswer(bool answer, int calls, EngineStatus status)
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        for (int i = 0; i < 3; i++) File.WriteAllText(Path.Combine(root, $"sus{i}.exe"), $"x{i}");
        var vt = new CountingVt(new VtResult(VtStatus.Found, 0, 0, 70, [], null, null));
        var asked = new List<(int, TimeSpan)>();
        var cached = new VirusTotal.CachedVt(vt, p);
        async Task<ScanReport> Scan() => await new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([new FakeEngine()], [])), [], cached, () => [], () => [])
            { ConfirmVt = (n, time) => { asked.Add((n, time)); return Task.FromResult(answer); } }
            .RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        var report = await Scan();
        Assert.Equal([(3, TimeSpan.FromSeconds(3))], asked);
        Assert.Equal(calls, vt.Calls);
        Assert.Equal(status, Assert.Single(report.EngineRuns, r => r.Engine == "VirusTotal").Status);
        await Scan();
        Assert.Equal(answer ? 1 : 2, asked.Count); // answers already stored need no question
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(4, 4)]
    [InlineData(5, 65)]
    [InlineData(20, 260)]
    public void VtEstimate_FollowsTheRateLimit(int files, int seconds) => Assert.Equal(TimeSpan.FromSeconds(seconds), VirusTotal.VtClient.Estimate(files));

    [Fact]
    public async Task HashOnlyFiles_UncheckedByVt_AreListed()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        using (var fs = File.Create(Path.Combine(root, "big.bin"))) fs.SetLength(201L * 1024 * 1024);
        var report = await Scanner(p, [new FakeEngine()]).RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Contains(report.Unreadable, u => u.Contains("big.bin") && u.Contains("200 MB"));
    }

    [Fact]
    public async Task Progress_CountsTotal_AndProcessedReachesIt()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        for (int i = 0; i < 5; i++) File.WriteAllText(Path.Combine(root, $"f{i}.txt"), $"x{i}");
        var seen = new List<ScanProgress>();
        await Scanner(p, [new FakeEngine()]).RunAsync(Custom(root), new SyncProgress<ScanProgress>(seen.Add), new PauseGate(), CancellationToken.None);
        var after = seen.First(s => s.Phase.StartsWith("Başlangıç öğeleri")); // reported once the file stage (and the counter) finished
        Assert.Equal((5L, 5L, true, 1, 1), (after.Processed, after.Counted, after.CountDone, after.Step, after.Steps));
    }

    [Fact]
    public async Task ExtensionMismatch_OnEveryScannedFile_IsSuspicious()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllBytes(Path.Combine(root, "fatura.pdf"), [(byte)'M', (byte)'Z', 0, 0, 1, 2, 3]);
        var report = await Scanner(p, [new FakeEngine()]).RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        var r = Assert.Single(report.Results);
        Assert.Equal(Verdict.Suspicious, r.Verdict);
        Assert.Contains(r.Heuristics, h => h.Code == "EXT_MISMATCH");
    }

    [Fact]
    public async Task ProgramWithAnUnusualExtension_AloneIsNotSuspicious()
    {
        using var t = TestUtil.TempDir();
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllBytes(Path.Combine(root, "plugin.asi"), [(byte)'M', (byte)'Z', 0, 0, 1, 2, 3]);
        var report = await Scanner(new AppPaths(t.File("app")), [new FakeEngine()]).RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Empty(report.Results);
    }

    [Fact]
    public async Task ClamdTempFolder_IsNotScanned()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var tmp = Directory.CreateDirectory(Path.Combine(ClamAvEngine.TempRoot(p), "x")).FullName;
        File.WriteAllText(Path.Combine(tmp, "bad.tmp"), "x");
        var engine = new FakeEngine();
        await Scanner(p, [engine]).RunAsync(Custom(p.Data), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.DoesNotContain(engine.Seen, f => f.StartsWith(tmp));
    }

    sealed class Outside(string target) : ISystemScanner
    {
        public string Name => "AdwCleaner";
        public bool IsAvailable(AppPaths p) => true;
        public Task<EngineRun> RunAsync(AppPaths p, ScanKind kind, CancellationToken ct) =>
            Task.FromResult(new EngineRun(Name, EngineStatus.Ok, [new(Name, target, "PUP.X", true), new(Name, @"HKLM\Software\X", "PUP.Y", true)], null, null));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("hash")]
    [InlineData("path")]
    public async Task ExcludedFile_IsNotReported_ByTheAutostartCheckOrAnOutsideScanner(string? how)
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        var file = Path.Combine(root, "tool.exe"); // unsigned and started from Temp: suspicious without any engine
        File.WriteAllText(file, "x");
        var ex = new Exclusions(p);
        if (how == "hash") ex.AddHash(Analysis.FileFacts.Sha256Of(file));
        if (how == "path") ex.AddPath(file);
        var entry = new PersistenceEntry(PersistenceKind.RunKey, "r", "tool", file, file, null);
        async Task<List<string>> Found(params ISystemScanner[] outside) =>
            (await new SystemScanner(p, ex, (_, _) => Task.FromResult(new FileEngineSet([new FakeEngine()], [])), outside, null, () => [entry], () => [file])
                .RunAsync(new(ScanKind.Custom, root, new HashSet<string> { "AdwCleaner" }), NoProgress, new PauseGate(), CancellationToken.None)).Results.Select(r => r.Path).Order().ToList();
        Assert.Equal(how is null ? [file] : [], await Found());
        Assert.Equal(how is null ? [file, @"HKLM\Software\X"] : [@"HKLM\Software\X"], await Found(new Outside(file)));
    }
}

public class ExclusionsTests
{
    [Fact]
    public void Exclusions_PathBoundary()
    {
        using var t = TestUtil.TempDir();
        var ex = new Exclusions(new AppPaths(t.Path));
        ex.AddPath(@"C:\a");
        Assert.True(ex.IsExcludedPath(@"C:\A\x.exe"));
        Assert.True(ex.IsExcludedPath(@"c:\a"));
        Assert.False(ex.IsExcludedPath(@"C:\ab\x.exe"));
        Assert.True(new Exclusions(new AppPaths(t.Path)).IsExcludedPath(@"C:\a\b"), "persisted");
    }

    [Fact]
    public void Exclusions_WholeDrive_CanBeRemovedAgain()
    {
        using var t = TestUtil.TempDir();
        var ex = new Exclusions(new AppPaths(t.Path));
        ex.AddPath(@"C:\");
        Assert.True(ex.IsExcludedPath(@"C:\x.exe"));
        ex.RemovePath(Assert.Single(ex.Paths)); // the settings page passes the stored text back
        Assert.Empty(ex.Paths);
    }

    [Fact]
    public void Exclusions_FalsePositive_AddsHash()
    {
        using var t = TestUtil.TempDir();
        var ex = new Exclusions(new AppPaths(t.Path));
        ex.MarkFalsePositive(new TargetResult(@"C:\x.exe", "ABCDEF", Verdict.Suspicious, [], [], [], null));
        Assert.True(ex.IsExcludedHash("abcdef"));
        ex.RemoveHash("abcdef");
        Assert.False(ex.IsExcludedHash("abcdef"));
    }
}

public class ScanTargetsTests
{
    [Fact]
    public void Enumerate_Custom_SkipsQuarantineAndReparse()
    {
        using var t = TestUtil.TempDir();
        var root = Directory.CreateDirectory(t.File("root")).FullName;
        File.WriteAllText(Path.Combine(root, "a.txt"), "a");
        Directory.CreateDirectory(Path.Combine(root, "quarantine"));
        File.WriteAllText(Path.Combine(root, "quarantine", "q.qbin"), "q");
        var outside = Directory.CreateDirectory(t.File("outside")).FullName;
        File.WriteAllText(Path.Combine(outside, "o.txt"), "o");
        Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{Path.Combine(root, "link")}\" \"{outside}\"") { CreateNoWindow = true, UseShellExecute = false })!.WaitForExit();
        Assert.True(Directory.Exists(Path.Combine(root, "link")));

        var files = ScanTargets.Enumerate(ScanKind.Custom, root, [], [], Path.Combine(root, "quarantine")).ToList();
        Assert.Equal([Path.Combine(root, "a.txt")], files);
    }

    [Fact]
    public void Enumerate_Quick_IncludesExtraFilesOnce()
    {
        var files = ScanTargets.Enumerate(ScanKind.Quick, null, [@"C:\Windows\System32\cmd.exe", @"c:\windows\system32\CMD.exe"], [], @"C:\nowhere").ToList();
        Assert.Single(files, f => f.Equals(@"C:\Windows\System32\cmd.exe", StringComparison.OrdinalIgnoreCase));
    }
}

public class SystemScannerTests
{
    static SystemScanner Scanner(AppPaths p, IFileEngine engine, int batch = 500) =>
        new(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([engine], [])), [], null, () => [], () => []) { BatchSize = batch };

    static ScanRequest Custom(string root) => new(ScanKind.Custom, root, new HashSet<string> { "ClamAV" });
    static readonly IProgress<ScanProgress> NoProgress = new SyncProgress<ScanProgress>(_ => { });

    [Fact, Trait("Category", "Integration")]
    public async Task Scanner_Custom_FindsEicar_Malicious()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = t.File("scan");
        var eicar = TestUtil.WriteEicar(root);
        File.WriteAllText(Path.Combine(root, "clean.txt"), "merhaba");
        var s = new SystemScanner(p, new Exclusions(p), (r, ct) => EngineFactory.StartFileEnginesAsync(p, ct, yara: false), [], null, () => [], () => []);
        var report = await s.RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        var hit = Assert.Single(report.Results);
        Assert.Equal(eicar, hit.Path);
        Assert.Equal(Verdict.Malicious, hit.Verdict);
        Assert.Equal(2, report.Stats.FilesScanned);
        Assert.Equal(1, report.Stats.CleanCount);
        Assert.False(report.Cancelled);
    }

    [Fact]
    public async Task Scanner_LockedFile_GoesToUnreadable()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllText(Path.Combine(root, "ok.txt"), "x");
        var locked = Path.Combine(root, "locked.txt");
        File.WriteAllText(locked, "x");
        using var hold = new FileStream(locked, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var report = await Scanner(p, new FakeEngine()).RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Single(report.Unreadable, u => u.StartsWith(locked + ": "));
        Assert.Equal(1, report.Stats.FilesScanned);
    }

    [Fact]
    public async Task Scanner_Over200MB_HashOnly()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        using (var fs = File.Create(Path.Combine(root, "big.bin"))) fs.SetLength(201L * 1024 * 1024);
        File.WriteAllText(Path.Combine(root, "small.txt"), "x");
        var engine = new FakeEngine();
        var report = await Scanner(p, engine).RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Equal([Path.Combine(root, "small.txt")], engine.Seen);
        Assert.Equal(2, report.Stats.FilesScanned);
    }

    [Fact]
    public async Task Scanner_ExcludedPath_Skipped()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllText(Path.Combine(root, "bad1.exe"), "x");
        new Exclusions(p).AddPath(root);
        var engine = new FakeEngine();
        var report = await Scanner(p, engine).RunAsync(Custom(root), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Empty(engine.Seen);
        Assert.Equal(1, report.Stats.FilesSkipped);
    }

    [Fact]
    public async Task Scanner_Cancel_ReturnsPartialReport()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        for (int i = 0; i < 50; i++) File.WriteAllText(Path.Combine(root, $"bad{i}.exe"), "x");
        using var cts = new CancellationTokenSource();
        var engine = new FakeEngine(_ => cts.Cancel());
        var report = await Scanner(p, engine, batch: 1).RunAsync(Custom(root), NoProgress, new PauseGate(), cts.Token);
        Assert.True(report.Cancelled);
        Assert.InRange(report.Results.Count, 1, 49);
    }

    [Fact]
    public async Task Scanner_Pause_StopsProgress()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllText(Path.Combine(root, "a.txt"), "x");
        var gate = new PauseGate();
        gate.Pause();
        var engine = new FakeEngine();
        var run = Scanner(p, engine).RunAsync(Custom(root), NoProgress, gate, CancellationToken.None);
        await Task.Delay(300);
        Assert.False(run.IsCompleted);
        Assert.Empty(engine.Seen);
        gate.Resume();
        await run;
        Assert.Single(engine.Seen);
    }
}

public class ScanSpeedTests
{
    static readonly IProgress<ScanProgress> NoProgress = new SyncProgress<ScanProgress>(_ => { });

    sealed class FakeOutside(string name, Func<Task> run) : ISystemScanner
    {
        public string Name => name;
        public IReadOnlyList<Detection> Finds { get; init; } = [];
        public bool IsAvailable(AppPaths p) => true;
        public async Task<EngineRun> RunAsync(AppPaths p, ScanKind kind, CancellationToken ct) { await run(); return new(name, EngineStatus.Ok, Finds, null, null); }
    }

    [Fact]
    public async Task SecondScan_SkipsKnownClean_ButRescansThreatsAndIncomplete_UntilItExpires()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        foreach (var f in new[] { "clean.txt", "bad.exe", "limit.jar" }) File.WriteAllText(Path.Combine(root, f), f);
        var clock = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.Parse("2026-12-18T12:00:00Z"));
        async Task<(List<string?> Seen, ScanReport Report)> Scan()
        {
            var e = new FakeEngine { RemembersClean = true };
            var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([e], [])), [], null, () => [], () => []) { Time = clock };
            var r = await s.RunAsync(new(ScanKind.Custom, root, new HashSet<string>()), NoProgress, new PauseGate(), CancellationToken.None);
            return (e.Seen.Select(Path.GetFileName).Order().ToList(), r);
        }

        var first = await Scan();
        Assert.Equal(["bad.exe", "clean.txt", "limit.jar"], first.Seen);
        Assert.Single(first.Report.Unreadable, u => u.Contains("limit.jar") && u.Contains("tam tarayamadı"));
        Assert.Equal((3, 1), (first.Report.Stats.FilesScanned, first.Report.Stats.CleanCount)); // the incomplete file is not "clean"

        var second = await Scan();
        Assert.Equal(["bad.exe", "limit.jar"], second.Seen);
        Assert.Contains(second.Report.EngineRuns, r => r.Engine == "Fake" && r.Error!.StartsWith("1 dosya"));

        File.WriteAllText(Path.Combine(root, "clean.txt"), "değişti");
        Assert.Contains("clean.txt", (await Scan()).Seen);

        clock.Advance(CleanCache.MaxAge);
        Assert.Contains("clean.txt", (await Scan()).Seen);
    }

    [Fact]
    public void CleanCache_KeepsCleanAndGaveUpApart_AndSurvivesABrokenFile()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        string a = new('a', 64), b = new('b', 64);
        var c = new CleanCache(p);
        c.AddClean(a); c.AddGaveUp(b); c.Save();
        var again = new CleanCache(p);
        Assert.Equal((true, false, false, true), (again.IsKnownClean(a), again.IsKnownGaveUp(a), again.IsKnownClean(b), again.IsKnownGaveUp(b)));
        File.WriteAllBytes(Path.Combine(p.Data, "clean.cache"), new byte[37]);
        Assert.False(new CleanCache(p).IsKnownClean(a));
    }

    [Fact]
    public async Task OwnYaraListFile_IsSkipped_ButALookalikeIsScanned()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var own = YaraEngine.NewListFile();
        var lookalike = t.File($"vs-yara-{Guid.NewGuid():N}.txt");
        File.WriteAllText(own, "x");
        File.WriteAllText(lookalike, "x");
        try
        {
            async Task<List<string>> Seen(string file)
            {
                var e = new FakeEngine();
                var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([e], [])), [], null, () => [], () => []);
                Assert.Empty((await s.RunAsync(new(ScanKind.Custom, file, new HashSet<string>()), NoProgress, new PauseGate(), CancellationToken.None)).Unreadable);
                return e.Seen;
            }
            Assert.Empty(await Seen(own));
            Assert.Equal([lookalike], await Seen(lookalike));
        }
        finally { File.Delete(own); }
    }

    [Fact]
    public async Task OutsideScanners_RunSideBySide_AndOneFailureStaysItsOwn()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        var bothStarted = new CountdownEvent(2);
        Task Meet() => Task.Run(() => { bothStarted.Signal(); if (!bothStarted.Wait(TimeSpan.FromSeconds(20))) throw new TimeoutException("sırayla çalıştı"); });
        ISystemScanner[] outside = [new FakeOutside("A", Meet), new FakeOutside("Broken", () => throw new InvalidOperationException("bozuk")), new FakeOutside("B", Meet)];
        var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([], [])), outside, null, () => [], () => []);
        var r = await s.RunAsync(new(ScanKind.Custom, root, new HashSet<string> { "A", "Broken", "B" }), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.Equal([("A", EngineStatus.Ok), ("Broken", EngineStatus.Failed), ("B", EngineStatus.Ok)], r.EngineRuns.Where(e => e.Engine != "VirusTotal").Select(e => (e.Engine, e.Status)));
    }

    [Fact]
    public async Task OutsideScanner_RunsWhileFilesAreScanned_AndNeverReportsClamdCopies()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllText(Path.Combine(root, "a.txt"), "x");
        using var outsideStarted = new ManualResetEventSlim();
        var met = false;
        var files = new FakeEngine(_ => met = outsideStarted.Wait(TimeSpan.FromSeconds(20)));
        var copy = Path.Combine(ClamAvEngine.TempRoot(p), "x", "copy.exe");
        var tool = new FakeOutside("A", () => { outsideStarted.Set(); return Task.CompletedTask; }) { Finds = [new("A", copy, "Test.Bad", true), new("A", "MSRT", "Test.Bad", true)] };
        var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([files], [])), [tool], null, () => [], () => []);
        var r = await s.RunAsync(new(ScanKind.Custom, root, new HashSet<string> { "A" }), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.True(met);
        Assert.Equal("MSRT", Assert.Single(r.Results).Path);
    }

    [Fact]
    public async Task ManyArchives_DoNotHoldUpTheOtherFiles()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        var zips = Math.Max(8, Environment.ProcessorCount) * 2; // more than there are batches at once
        for (int i = 0; i < zips; i++) File.WriteAllText(Path.Combine(root, $"a{i:000}.jar"), $"PK{i}");
        File.WriteAllText(Path.Combine(root, "z.txt"), "x");
        using var otherSeen = new ManualResetEventSlim();
        var waitedInVain = false;
        var e = new FakeEngine(f => { if (f[0].EndsWith("z.txt")) otherSeen.Set(); else if (!otherSeen.Wait(TimeSpan.FromSeconds(10))) waitedInVain = true; });
        var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([e], [])), [], null, () => [], () => []) { BatchSize = 1 };
        var r = await s.RunAsync(new(ScanKind.Custom, root, new HashSet<string>()), NoProgress, new PauseGate(), CancellationToken.None);
        Assert.False(waitedInVain);
        Assert.Equal(zips + 1, r.Stats.FilesScanned);
    }

    [Fact]
    public async Task Cancel_StopsTheOutsideScannerToo()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        File.WriteAllText(Path.Combine(root, "a.txt"), "x");
        using var cts = new CancellationTokenSource();
        var tool = new FakeOutside("A", () => { cts.Cancel(); return Task.Delay(Timeout.Infinite, cts.Token); });
        var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([new FakeEngine()], [])), [tool], null, () => [], () => []);
        var r = await s.RunAsync(new(ScanKind.Custom, root, new HashSet<string> { "A" }), NoProgress, new PauseGate(), cts.Token).WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(r.Cancelled);
    }

    [Fact]
    public async Task CachedVt_AsksOnce_ExpiresAndNeverKeepsFailures()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        var clock = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.Parse("2026-12-18T12:00:00Z"));
        var found = new CountingVt(new VtResult(VtStatus.Found, 2, 0, 70, [], null, null));
        async Task Ask(IVtLookup vt) => await new VirusTotal.CachedVt(vt, p, clock).LookupAsync("abc", CancellationToken.None);
        var down = new CountingVt(VtResult.Unavailable("kota"));
        await Ask(down); await Ask(down);
        Assert.Equal(2, down.Calls);
        await Ask(found); await Ask(found);
        Assert.Equal(1, found.Calls);
        clock.Advance(TimeSpan.FromDays(7));
        await Ask(found);
        Assert.Equal(2, found.Calls);
    }
}
