using VirusScanner.Core.Engines;
using VirusScanner.Core.Reports;
using VirusScanner.Core.Scanning;

namespace VirusScanner.Core.Tests;

public class RescanTests
{
    /// <summary>In the first scan every file runs out of time; afterwards only "slow" ones do.</summary>
    sealed class TimedClamAv(bool hurried, Action<string>? onFile = null) : IFileEngine
    {
        public List<string> Seen { get; } = [];
        public string Name => "ClamAV";
        public bool RemembersClean => true;
        public Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct, Action<IncompleteScan>? onIncomplete = null)
        {
            var hits = new List<Detection>();
            foreach (var f in paths)
            {
                var name = Path.GetFileName(f);
                onFile?.Invoke(name);
                lock (Seen) Seen.Add(name);
                if (name.StartsWith("many")) onIncomplete?.Invoke(new(f, "içinde çok fazla dosya var", true));
                else if (hurried || name.StartsWith("slow")) onIncomplete?.Invoke(new(f, "30 saniyelik " + ClamAvEngine.TimeLimitReached, true));
                else if (name.StartsWith("bad")) hits.Add(new("ClamAV", f, "Test.Bad", true));
            }
            return Task.FromResult<IReadOnlyList<Detection>>(hits);
        }
    }

    static readonly IProgress<ScanProgress> NoProgress = new SyncProgress<ScanProgress>(_ => { });

    static async Task<(AppPaths P, string Root, ScanReport Report)> FirstScan(TempDir t, params string[] names)
    {
        var p = new AppPaths(t.File("app"));
        var root = Directory.CreateDirectory(t.File("scan")).FullName;
        foreach (var n in names) File.WriteAllText(Path.Combine(root, n), n);
        var s = new SystemScanner(p, new Exclusions(p), (_, _) => Task.FromResult(new FileEngineSet([new TimedClamAv(hurried: true)], [])), [], null, () => [], () => []);
        return (p, root, await s.RunAsync(new(ScanKind.Custom, root, new HashSet<string> { "ClamAV" }), NoProgress, new PauseGate(), CancellationToken.None));
    }

    static Task<(ScanReport Report, string? Error)> Again(AppPaths p, ScanReport r, IFileEngine e, CancellationToken ct = default) =>
        Rescan.RunAsync(p, new Exclusions(p), r, _ => Task.FromResult(new FileEngineSet([e], [])), NoProgress, new PauseGate(), ct);

    [Fact]
    public async Task ScansOnlyWhatRanOutOfTime_AndUpdatesTheReport()
    {
        using var t = TestUtil.TempDir();
        var (p, root, first) = await FirstScan(t, "ok.jar", "bad.jar", "slow.jar", "many.jar", "gone.jar");
        Assert.Equal((0, 4), (first.Stats.CleanCount, Rescan.Files(first).Count));
        File.Delete(Path.Combine(root, "gone.jar"));

        // Through the store, because the button also works on a saved report.
        var store = new ReportStore(p);
        var json = store.Save(first);
        var engine = new TimedClamAv(hurried: false);
        var (now, error) = await Again(p, store.Load(json), engine);

        Assert.Null(error);
        Assert.Equal(["bad.jar", "ok.jar", "slow.jar"], engine.Seen.Order());
        Assert.Equal((Path.Combine(root, "bad.jar"), Verdict.Malicious), (Assert.Single(now.Results).Path, now.Results[0].Verdict));
        Assert.Single(now.EngineRuns.Single(e => e.Engine == "ClamAV").Detections);
        Assert.Equal(1, now.Stats.CleanCount);
        Assert.Equal(["many.jar", "slow.jar"], now.Unreadable.Select(u => Path.GetFileName(u[..u.IndexOf(": ClamAV")])).Order());
        Assert.Empty(Rescan.Files(now)); // what failed twice is not offered a third time

        store.Update(json, now);
        Assert.Single(store.LoadAll());
        Assert.Single(store.Load(json).Results);
        Assert.Contains("bad.jar", File.ReadAllText(Path.ChangeExtension(json, ".html")));
    }

    [Fact]
    public async Task AfterACancelOrACrash_TheRestIsStillOffered()
    {
        using var t = TestUtil.TempDir();
        var (p, _, first) = await FirstScan(t, "a.jar", "b.jar");
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var (cancelled, error) = await Again(p, first, new TimedClamAv(hurried: false), cts.Token);
        Assert.Equal((2, null), (Rescan.Files(cancelled).Count, error));

        var (crashed, why) = await Again(p, first, new TimedClamAv(hurried: false, _ => throw new InvalidOperationException("clamd kapandı")));
        Assert.Equal((2, "clamd kapandı"), (Rescan.Files(crashed).Count, why));
        Assert.Equal(0, crashed.Stats.CleanCount);
    }
}
