using Microsoft.Extensions.Time.Testing;
using VirusScanner.Core.Analysis;
using VirusScanner.Core.Engines;
using VirusScanner.Core.Scanning;

namespace VirusScanner.Core.Tests;

public class WarmEngineSetTests
{
    sealed class DisposableEngine : IFileEngine, IAsyncDisposable
    {
        public bool Disposed;
        public string Name => "Fake";
        public Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct, Action<IncompleteScan>? onIncomplete = null) => Task.FromResult<IReadOnlyList<Detection>>([]);
        public ValueTask DisposeAsync() { Disposed = true; return default; }
    }

    [Fact]
    public async Task Engines_AreReused_UntilIdleOrUpdated()
    {
        var clock = new FakeTimeProvider();
        var started = new List<DisposableEngine>();
        var stamp = "1";
        IReadOnlyList<string> missing = [];
        await using var warm = new WarmEngineSet(_ => { started.Add(new()); return Task.FromResult(new FileEngineSet([started[^1]], missing)); }, () => stamp, TimeSpan.FromMinutes(3), clock);
        Task<IFileEngine> Use() => warm.UseAsync(s => Task.FromResult(s.Engines[0]), CancellationToken.None);

        Assert.False(warm.IsWarm);
        Assert.Same(await Use(), await Use());
        clock.Advance(TimeSpan.FromMinutes(2)); await Use(); clock.Advance(TimeSpan.FromMinutes(2)); // each use starts the wait again
        Assert.True(warm.IsWarm);

        stamp = "2"; // new signatures
        var second = await Use();
        Assert.Same(started[1], second);
        Assert.True(started[0].Disposed);

        clock.Advance(TimeSpan.FromMinutes(3));
        Assert.True(SpinWait.SpinUntil(() => started[1].Disposed, 5000));
        Assert.False(warm.IsWarm);

        missing = ["ClamAV başlatılamadı"]; await Use(); await Use(); // an incomplete start is tried again
        Assert.Equal(4, started.Count);
    }

    [Fact]
    public async Task FailedStart_IsReported_AndTheNextUseWorks()
    {
        var fail = true;
        await using var warm = new WarmEngineSet(_ => fail ? throw new InvalidOperationException("x") : Task.FromResult(new FileEngineSet([], [])), () => "", TimeSpan.FromMinutes(3));
        await Assert.ThrowsAsync<InvalidOperationException>(() => warm.UseAsync(_ => Task.FromResult(1), CancellationToken.None));
        fail = false;
        Assert.Equal(1, await warm.UseAsync(_ => Task.FromResult(1), CancellationToken.None));
    }

    sealed class MeetingEngine(string name, CountdownEvent all) : IFileEngine, IVtLookup
    {
        public string Name => name;
        void Meet() { all.Signal(); if (!all.Wait(TimeSpan.FromSeconds(20))) throw new TimeoutException("sırayla çalıştı"); }
        public async Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct, Action<IncompleteScan>? onIncomplete = null)
        { await Task.Yield(); Meet(); return [new(name, paths[0], "T", false)]; }
        public async Task<VtResult> LookupAsync(string sha256, CancellationToken ct) { await Task.Yield(); Meet(); return VtResult.NotFoundFor(sha256); }
    }

    [Fact]
    public async Task FileAnalysis_AsksEnginesAndVirusTotalSideBySide_InAFixedOrder()
    {
        using var t = TestUtil.TempDir();
        var file = t.File("a.txt");
        File.WriteAllText(file, "x");
        var all = new CountdownEvent(3);
        var r = await new FileAnalyzer([new MeetingEngine("A", all), new MeetingEngine("B", all)], new MeetingEngine("VT", all)).AnalyzeAsync(file, CancellationToken.None);
        Assert.Equal([("A", EngineStatus.Ok, 1), ("B", EngineStatus.Ok, 1)], r.Engines.Select(e => (e.Engine, e.Status, e.Detections.Count)));
        Assert.Equal(VtStatus.NotFound, r.Vt!.Status);
        Assert.Equal(["YARA kuralı: T", "YARA kuralı: T"], r.Reasons);
    }

    [Fact]
    public async Task LongScan_SavesTheCleanFiles_BeforeItEnds()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        foreach (var n in new[] { "1.txt", "2.txt" }) File.WriteAllText(Path.Combine(root, n), n);
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var cache = Path.Combine(p.Data, "clean.cache");
        int calls = 0;
        bool savedMidScan = false;
        var engine = new FakeEngine(_ =>
        {
            if (Interlocked.Increment(ref calls) != 2) return; // the second batch hangs, as a huge archive would
            savedMidScan = SpinWait.SpinUntil(() => { clock.Advance(TimeSpan.FromMinutes(5)); Thread.Sleep(20); return File.Exists(cache) && new FileInfo(cache).Length == 24; }, 10_000);
        }) { RemembersClean = true };
        var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([engine], [])), [], null, () => [], () => []) { BatchSize = 1, Time = clock };
        await s.RunAsync(new(ScanKind.Custom, root, new HashSet<string>()), new SyncProgress<ScanProgress>(_ => { }), new PauseGate(), CancellationToken.None);
        Assert.True(savedMidScan);
    }
}
