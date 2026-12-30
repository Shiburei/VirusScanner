using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Scanning;

/// <summary>
/// Scans the files again that ClamAV did not finish in time. Fewer files at once than in a normal scan: that takes about as long in total,
/// but each file gets more of the processor, so far fewer reach the limit again.
/// </summary>
public static partial class Rescan
{
    internal const string GaveUpBefore = "önceki taramada sınıra takıldı", TriedAgain = "yeniden denemede de bitmedi: ";
    const string NotFinished = " tam tarayamadı, ";
    static readonly int FilesAtOnce = Math.Max(1, Environment.ProcessorCount / 2);

    /// <summary>An entry of <see cref="ScanReport.Unreadable"/>; saved reports keep only this text, so <see cref="Files"/> reads it back.</summary>
    internal static string Message(string path, string engine, string reason) => $"{path}: {engine}{NotFinished}{reason}";

    public static int CountUnfinished(ScanReport r) =>
        r.Unreadable.Where(u => u.Contains(NotFinished, StringComparison.Ordinal)).Select(u => u[..u.IndexOf(": ", StringComparison.Ordinal)])
            .Distinct(StringComparer.OrdinalIgnoreCase).Count(); // a file that two engines did not finish is still one file

    [GeneratedRegex("^(?<path>.+): ClamAV" + NotFinished + "(?<reason>.+)$")]
    private static partial Regex Entry();

    /// <summary>Files that more time may finish. Too many files inside, or too large, stays that way, and so does a file that was already tried again.</summary>
    public static IReadOnlyList<string> Files(ScanReport r) => r.Unreadable.Select(PathToRetry).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    static string? PathToRetry(string entry) =>
        Entry().Match(entry) is { Success: true } m && !m.Groups["reason"].Value.StartsWith(TriedAgain, StringComparison.Ordinal)
        && (m.Groups["reason"].Value.EndsWith(ClamAvEngine.TimeLimitReached, StringComparison.Ordinal) || m.Groups["reason"].Value == GaveUpBefore)
            ? m.Groups["path"].Value : null;

    /// <summary>Returns the report with the new results worked in; after a cancel or an engine error, with those so far. Error: why it stopped early.</summary>
    public static async Task<(ScanReport Report, string? Error)> RunAsync(AppPaths p, Exclusions exclusions, ScanReport report,
        Func<CancellationToken, Task<FileEngineSet>> startClamAv, IProgress<ScanProgress> progress, PauseGate pause, CancellationToken ct)
    {
        var files = Files(report);
        var finished = new ConcurrentDictionary<string, string?>(StringComparer.OrdinalIgnoreCase); // path -> what is still missing, null when nothing is
        var hashes = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var cleanFiles = new ConcurrentBag<string>();
        var found = new ConcurrentBag<Detection>();
        var clean = new CleanCache(p);
        string? error = null;
        void Report(string phase, string? current = null) =>
            progress.Report(new(finished.Count, files.Count, current, found.Count, phase, finished.Count, files.Count, true, 1, 1));

        try
        {
            Report("ClamAV başlatılıyor");
            await using var set = await startClamAv(ct);
            if (set.Engines.Count == 0) return (report, set.Missing.FirstOrDefault() ?? "ClamAV bulunamadı");
            var engine = set.Engines[0];
            await Parallel.ForEachAsync(files, new ParallelOptions { MaxDegreeOfParallelism = FilesAtOnce, CancellationToken = ct }, async (f, token) =>
            {
                await pause.WaitAsync(token);
                Report("Yarım kalanlar taranıyor", f);
                string? missing = null;
                try
                {
                    string sha;
                    using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16))
                        sha = Convert.ToHexString(await SHA256.HashDataAsync(fs, token)).ToLowerInvariant();
                    if (!exclusions.IsExcludedPath(f) && !exclusions.IsExcludedHash(sha))
                    {
                        hashes[f] = sha;
                        IReadOnlyList<Detection> hits = [];
                        if (!clean.IsKnownClean(sha)) // the same content is often there several times
                            hits = await engine.ScanFilesAsync([f], token, i =>
                            {
                                missing = Message(f, engine.Name, TriedAgain + i.Reason);
                                if (i.HitLimit) clean.AddGaveUp(sha);
                            });
                        foreach (var d in hits) found.Add(d);
                        if (missing is null && hits.Count == 0) { clean.AddClean(sha); cleanFiles.Add(f); }
                    }
                }
                catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { } // gone, so nothing is left to scan
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { missing = $"{f}: {e.Message}"; }
                finished[f] = missing;
                Report("Yarım kalanlar taranıyor");
            });
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception e) when (e is InvalidOperationException or System.Net.Sockets.SocketException) { error = e.Message; } // clamd died
        clean.Save();

        var results = report.Results.ToList();
        foreach (var g in found.GroupBy(d => d.Target, StringComparer.OrdinalIgnoreCase))
        {
            var i = results.FindIndex(r => r.Path.Equals(g.Key, StringComparison.OrdinalIgnoreCase));
            var old = i >= 0 ? results[i] : new TargetResult(g.Key, hashes[g.Key], Verdict.Clean, [], [], [], null);
            IReadOnlyList<Detection> all = [.. old.Detections, .. g];
            var (verdict, reasons) = VerdictEngine.Evaluate(all, old.Vt, old.Heuristics, null);
            var now = old with { Sha256 = hashes[g.Key], Detections = all, Verdict = verdict, Reasons = reasons };
            if (i >= 0) results[i] = now; else results.Add(now);
        }
        var listed = results.Select(r => r.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return (report with
        {
            Results = results.OrderByDescending(r => r.Verdict).ToList(),
            EngineRuns = report.EngineRuns.Select(e => e.Engine == "ClamAV" ? e with { Detections = [.. e.Detections, .. found] } : e).ToList(),
            Unreadable = report.Unreadable.Where(u => PathToRetry(u) is not { } f || !finished.ContainsKey(f)).Concat(finished.Values.OfType<string>()).OrderBy(x => x).ToList(),
            Stats = report.Stats with { CleanCount = report.Stats.CleanCount + cleanFiles.Count(f => !listed.Contains(f)) },
        }, error);
    }
}
