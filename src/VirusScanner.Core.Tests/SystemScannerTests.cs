using System.Diagnostics;
using VirusScanner.Core.Engines;
using VirusScanner.Core.Scanning;

namespace VirusScanner.Core.Tests;

sealed class SyncProgress<T>(Action<T> a) : IProgress<T> { public void Report(T v) => a(v); }

sealed class FakeEngine(Action<IReadOnlyList<string>>? onCall = null) : IFileEngine
{
    public List<string> Seen { get; } = [];
    public string Name => "Fake";
    public Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct)
    {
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
    public Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct) => throw ex;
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
        for (int i = 0; i < 5; i++) File.WriteAllText(Path.Combine(root, $"bad{i}.exe"), "x");
        using var cts = new CancellationTokenSource();
        var engine = new FakeEngine(_ => cts.Cancel());
        var report = await Scanner(p, engine, batch: 1).RunAsync(Custom(root), NoProgress, new PauseGate(), cts.Token);
        Assert.True(report.Cancelled);
        Assert.InRange(report.Results.Count, 1, 4);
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
