using System.Text;
using System.Text.RegularExpressions;

namespace VirusScanner.Core.Engines;

public sealed partial class YaraEngine(string yaraExe, string compiledRules) : IFileEngine
{
    const int BatchSize = 500;
    static readonly TimeSpan BatchTimeout = TimeSpan.FromMinutes(30);

    // Each run uses all cores already; batches overlap, so this keeps their number in check.
    readonly SemaphoreSlim _runs = new(8);

    public string Name => "YARA";

    // Exact paths, not a name pattern: a pattern would let malware hide by using the same name.
    static readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> OwnLists = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>True for a list file this process made in Temp, which a scan of Temp would otherwise pick up and report.</summary>
    public static bool IsOwnListFile(string path) => OwnLists.ContainsKey(path);

    internal static string NewListFile()
    {
        var f = Path.GetFullPath(Path.Combine(Path.GetTempPath(), $"vs-yara-{Guid.NewGuid():N}.txt"));
        OwnLists[f] = 0;
        return f;
    }

    public static async Task<string> CompileAsync(string yaracExe, IReadOnlyList<string> ruleFiles, string outPath, CancellationToken ct)
    {
        var tmp = outPath + ".tmp";
        var r = await ProcessRunner.RunAsync(yaracExe, ["-w", .. ruleFiles, tmp], TimeSpan.FromMinutes(10), ct);
        if (r.ExitCode != 0 || !File.Exists(tmp))
        {
            if (File.Exists(tmp)) File.Delete(tmp);
            throw new InvalidOperationException("YARA kuralları derlenemedi: " + (r.StdErr + r.StdOut).Trim());
        }
        File.Move(tmp, outPath, overwrite: true); // a failed compile never replaces the previous rules
        return outPath;
    }

    public async Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct, Action<IncompleteScan>? onIncomplete = null)
    {
        var all = new List<Detection>();
        foreach (var batch in paths.Chunk(BatchSize))
        {
            await _runs.WaitAsync(ct);
            var list = NewListFile();
            try
            {
                // yara64 on Windows reads --scan-list as UTF-16LE (no BOM); this also covers non-ASCII paths.
                await File.WriteAllLinesAsync(list, batch.Select(Extended), new UnicodeEncoding(false, false), ct);
                var r = await ProcessRunner.RunAsync(yaraExe,
                    ["-C", "-w", "-f", $"--threads={Environment.ProcessorCount}", "--scan-list", compiledRules, list],
                    BatchTimeout, ct, outputEncoding: new UTF8Encoding(false));
                if (r.TimedOut) throw new TimeoutException("YARA zaman aşımına uğradı");
                // Unloadable rules exit non-zero with no matches: never report that as "clean".
                if (r.ExitCode != 0 && string.IsNullOrWhiteSpace(r.StdOut))
                    throw new InvalidOperationException("YARA çalışamadı: " + (r.StdErr.Trim() is { Length: > 0 } err ? err : $"çıkış kodu {r.ExitCode}"));
                all.AddRange(ParseOutput(r.StdOut));
                // A file YARA cannot open leaves the exit code at 0; only this output tells it apart from a clean one.
                if (onIncomplete != null) foreach (var i in ParseErrors(r.StdErr, batch)) onIncomplete(i);
            }
            finally { _runs.Release(); File.Delete(list); }
        }
        return all;
    }

    const string Prefix = @"\\?\", UncPrefix = @"\\?\UNC\";

    /// <summary>Without this prefix YARA cannot open paths of 260 characters or more.</summary>
    static string Extended(string path) => path.StartsWith(Prefix, StringComparison.Ordinal) ? path
        : path.StartsWith(@"\\", StringComparison.Ordinal) ? UncPrefix + path[2..] : Prefix + path;

    static string Plain(string path) => path.StartsWith(UncPrefix, StringComparison.Ordinal) ? @"\\" + path[UncPrefix.Length..]
        : path.StartsWith(Prefix, StringComparison.Ordinal) ? path[Prefix.Length..] : path;

    [GeneratedRegex(@"^error scanning (?<path>.+?): (?<reason>.+?)\r?$", RegexOptions.Multiline)]
    private static partial Regex ScanError();

    /// <summary>YARA writes other letters than ASCII as "?" or in the Windows code page here, so paths are compared without them.</summary>
    [GeneratedRegex(@"[^\x20-\x3E\x40-\x7E]+")]
    private static partial Regex LostLetters();

    internal static IEnumerable<IncompleteScan> ParseErrors(string stderr, IReadOnlyList<string> batch)
    {
        if (ScanError().Matches(stderr) is not { Count: > 0 } errors) return [];
        static string Key(string path) => LostLetters().Replace(path, "?");
        var byKey = batch.ToLookup(Key, StringComparer.OrdinalIgnoreCase);
        // Names that differ only in lost letters are all listed: one too many is better than one that passes as clean.
        return errors.SelectMany(m =>
        {
            var path = Plain(m.Groups["path"].Value);
            var reason = m.Groups["reason"].Value is "could not open file" ? "dosya açılamadı" : m.Groups["reason"].Value;
            return byKey[Key(path)].DefaultIfEmpty(path).Select(f => new IncompleteScan(f, reason, false));
        }).DistinctBy(i => i.Path, StringComparer.OrdinalIgnoreCase);
    }

    public static IReadOnlyList<Detection> ParseOutput(string stdout)
    {
        var res = new List<Detection>();
        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var sp = line.IndexOf(' ');
            if (sp <= 0) continue;
            var rule = line[..sp];
            res.Add(new Detection("YARA", Plain(line[(sp + 1)..]), rule, false));
        }
        return res;
    }
}
