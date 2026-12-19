using System.Text;

namespace VirusScanner.Core.Engines;

public sealed class YaraEngine(string yaraExe, string compiledRules) : IFileEngine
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
                await File.WriteAllLinesAsync(list, batch, new UnicodeEncoding(false, false), ct);
                var r = await ProcessRunner.RunAsync(yaraExe,
                    ["-C", "-w", "-f", $"--threads={Environment.ProcessorCount}", "--scan-list", compiledRules, list],
                    BatchTimeout, ct, outputEncoding: new UTF8Encoding(false));
                if (r.TimedOut) throw new TimeoutException("YARA zaman aşımına uğradı");
                // Unloadable rules exit non-zero with no matches: never report that as "clean".
                if (r.ExitCode != 0 && string.IsNullOrWhiteSpace(r.StdOut))
                    throw new InvalidOperationException("YARA çalışamadı: " + (r.StdErr.Trim() is { Length: > 0 } err ? err : $"çıkış kodu {r.ExitCode}"));
                all.AddRange(ParseOutput(r.StdOut, null));
            }
            finally { _runs.Release(); File.Delete(list); }
        }
        return all;
    }

    public static IReadOnlyList<Detection> ParseOutput(string stdout, IReadOnlyDictionary<string, string>? pathMap)
    {
        var res = new List<Detection>();
        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var sp = line.IndexOf(' ');
            if (sp <= 0) continue;
            var rule = line[..sp];
            var path = line[(sp + 1)..];
            if (pathMap != null && pathMap.TryGetValue(path, out var real)) path = real;
            res.Add(new Detection("YARA", path, rule, false));
        }
        return res;
    }
}
