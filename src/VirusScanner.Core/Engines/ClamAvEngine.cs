using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace VirusScanner.Core.Engines;

/// <summary>
/// Runs clamd only for the lifetime of this object (spec S7/S24) and streams file bytes over INSTREAM,
/// so clamd never sees a path (no encoding/permission issues with Turkish or locked-by-ACL paths).
/// </summary>
public sealed class ClamAvEngine : IFileEngine, IAsyncDisposable
{
    const int ChunkSize = 64 * 1024;
    const string LimitPrefix = "Heuristics.Limits.Exceeded.";
    const int ConnectAttempts = 3;
    /// <summary>clamd's own default; a Quick scan passes less, because a few big archives would otherwise take most of the time.</summary>
    public static readonly TimeSpan DefaultTimeLimit = TimeSpan.FromSeconds(120);
    readonly Process _clamd;
    readonly int _port;
    readonly string _tempDir;
    readonly TimeSpan _timeLimit;
    // Batches overlap, so the limit is per engine: more connections than threads would only queue up inside clamd.
    readonly SemaphoreSlim _slots = new(Environment.ProcessorCount);
    // clamd unpacks every file of an archive to disk and mostly waits for that, so archives have their own slots:
    // in shared ones a folder full of them leaves the processor idle while all other files wait.
    readonly SemaphoreSlim _archives = new(Environment.ProcessorCount);

    internal const string TimeLimitReached = "süre sınırı doldu";
    public string Name => "ClamAV";
    public bool RemembersClean => true;
    internal int ProcessId => _clamd.Id;
    public bool IsRunning => !_clamd.HasExited;

    ClamAvEngine(Process clamd, int port, string tempDir, TimeSpan timeLimit) { _clamd = clamd; _port = port; _tempDir = tempDir; _timeLimit = timeLimit; }

    /// <summary>
    /// clamd writes every streamed file here, one subfolder per clamd. In the user's Temp folder a scan would find these copies and
    /// report them. A subfolder is deleted when its clamd stops, so nothing can hide in it for long.
    /// </summary>
    public static string TempRoot(AppPaths p) => Path.Combine(p.Data, "clamd-tmp");

    public static async Task<ClamAvEngine> StartAsync(AppPaths p, string clamDir, CancellationToken ct, TimeSpan? timeLimit = null)
    {
        var limit = timeLimit ?? DefaultTimeLimit;
        p.EnsureCreated();
        int port = FreePort();
        // Left behind when the app was closed mid-scan; a younger one may belong to a clamd that is still running.
        if (Directory.Exists(TempRoot(p)))
            foreach (var old in new DirectoryInfo(TempRoot(p)).GetDirectories().Where(d => d.CreationTimeUtc < DateTime.UtcNow.AddDays(-1))) TryDelete(old.FullName);
        var tempDir = Directory.CreateDirectory(Path.Combine(TempRoot(p), Guid.NewGuid().ToString("N"))).FullName;
        var conf = Path.Combine(p.Data, "clamd.conf");
        File.WriteAllText(conf, string.Join("\n",
            $"TCPSocket {port}",
            "TCPAddr 127.0.0.1",
            $"DatabaseDirectory {Path.Combine(clamDir, "database")}",
            $"MaxThreads {Environment.ProcessorCount * 2}",
            "StreamMaxLength 200M",
            "MaxFileSize 200M",
            "MaxScanSize 400M",
            $"MaxScanTime {(long)limit.TotalMilliseconds}",
            "AlertExceedsMax yes", // without it clamd answers OK for a file it gave up on
            "Foreground yes",
            $"LogFile {Path.Combine(p.Logs, "clamd.log")}",
            $"TemporaryDirectory {tempDir}",
            ""), new UTF8Encoding(false));

        var psi = new ProcessStartInfo(Path.Combine(clamDir, "clamd.exe")) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = clamDir };
        psi.ArgumentList.Add($"--config-file={conf}");
        var proc = Process.Start(psi) ?? throw new InvalidOperationException("clamd başlatılamadı");
        ChildProcessJob.Add(proc); // dies with the app even if the window is closed mid-scan
        var engine = new ClamAvEngine(proc, port, tempDir, limit);

        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(120);
            while (DateTime.UtcNow < deadline)
            {
                ct.ThrowIfCancellationRequested();
                if (proc.HasExited) throw new InvalidOperationException($"clamd kapandı (çıkış kodu {proc.ExitCode}); log: {Path.Combine(p.Logs, "clamd.log")}");
                try
                {
                    if ((await engine.CommandAsync("zPING\0", ct)).Trim() == "PONG") return engine;
                }
                catch (SocketException) { }
                catch (IOException) { }
                await Task.Delay(500, ct);
            }
            throw new TimeoutException("clamd 120 saniyede hazır olmadı");
        }
        catch
        {
            // Nobody else has a reference to it yet; while it loads signatures it does not listen, so asking it to stop is no use.
            if (!proc.HasExited) { proc.Kill(entireProcessTree: true); await proc.WaitForExitAsync(CancellationToken.None); }
            proc.Dispose();
            TryDelete(tempDir);
            throw;
        }
    }

    static void TryDelete(string dir)
    {
        try { Directory.Delete(dir, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // the next start tries again
    }

    static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    async Task<string> CommandAsync(string cmd, CancellationToken ct)
    {
        using var c = new TcpClient();
        await c.ConnectAsync(IPAddress.Loopback, _port, ct);
        var s = c.GetStream();
        await s.WriteAsync(Encoding.ASCII.GetBytes(cmd), ct);
        return await ReadReplyAsync(s, ct);
    }

    static async Task<string> ReadReplyAsync(Stream s, CancellationToken ct)
    {
        var ms = new MemoryStream();
        var buf = new byte[256];
        int n;
        while ((n = await s.ReadAsync(buf, ct)) > 0)
        {
            int z = Array.IndexOf(buf, (byte)0, 0, n);
            ms.Write(buf, 0, z >= 0 ? z : n);
            if (z >= 0) break;
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>A scan opens one connection per file, and one in many thousands can time out although clamd is fine; a new attempt uses a new local port.</summary>
    internal static async Task<TcpClient> ConnectAsync(int port, CancellationToken ct)
    {
        for (int attempt = 1; ; attempt++)
        {
            var c = new TcpClient();
            try { await c.ConnectAsync(IPAddress.Loopback, port, ct); return c; }
            catch (Exception e)
            {
                c.Dispose();
                if (e is not SocketException || attempt == ConnectAttempts) throw;
            }
            await Task.Delay(1000, ct);
        }
    }

    public async Task<Detection?> ScanStreamAsync(Stream input, string displayName, CancellationToken ct)
    {
        using var c = await ConnectAsync(_port, ct);
        var s = c.GetStream();
        await s.WriteAsync("zINSTREAM\0"u8.ToArray(), ct);
        var buf = new byte[ChunkSize + 4];
        int n;
        while ((n = await input.ReadAsync(buf.AsMemory(4, ChunkSize), ct)) > 0)
        {
            BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)n);
            await s.WriteAsync(buf.AsMemory(0, n + 4), ct);
        }
        await s.WriteAsync(new byte[4], ct);
        var reply = (await ReadReplyAsync(s, ct)).Trim();

        if (reply.EndsWith(" FOUND", StringComparison.Ordinal))
        {
            var name = reply["stream: ".Length..^" FOUND".Length];
            return new Detection(Name, displayName, name, true);
        }
        if (reply.EndsWith(" OK", StringComparison.Ordinal)) return null;
        throw new IOException($"ClamAV hatası: {reply}");
    }

    public async Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct, Action<IncompleteScan>? onIncomplete = null)
    {
        var found = new System.Collections.Concurrent.ConcurrentBag<Detection>();
        await Parallel.ForEachAsync(paths, new ParallelOptions { MaxDegreeOfParallelism = Environment.ProcessorCount, CancellationToken = ct },
            async (path, token) =>
            {
                var slots = IsZip(path) ? _archives : _slots;
                await slots.WaitAsync(token);
                try
                {
                    await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, ChunkSize, true);
                    var d = await ScanStreamAsync(fs, path, token);
                    if (d is null) return;
                    if (d.ThreatName.StartsWith(LimitPrefix, StringComparison.Ordinal)) onIncomplete?.Invoke(new(path, LimitText(d.ThreatName[LimitPrefix.Length..]), true));
                    else found.Add(d);
                }
                catch (Exception e) when (e is IOException or SocketException && _clamd.HasExited)
                {
                    throw new InvalidOperationException($"clamd tarama sırasında kapandı (çıkış kodu {_clamd.ExitCode})", e);
                }
                // One bad file must not fail (and so restart) the whole batch.
                catch (Exception e) when (e is IOException or UnauthorizedAccessException && onIncomplete != null)
                {
                    onIncomplete(new(path, e.Message, false));
                }
                finally { slots.Release(); }
            });
        return found.ToList();
    }

    static bool IsZip(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
            return fs.ReadByte() == 'P' && fs.ReadByte() == 'K';
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; } // the scan itself reports it
    }

    string LimitText(string limit) => limit switch
    {
        "MaxScanTime" => $"{_timeLimit.TotalSeconds:0} saniyelik {TimeLimitReached}",
        "MaxFiles" => "içinde çok fazla dosya var",
        _ => $"boyut sınırı aşıldı ({limit})",
    };

    public async ValueTask DisposeAsync()
    {
        if (_clamd.HasExited) { _clamd.Dispose(); TryDelete(_tempDir); return; }
        try { await CommandAsync("zSHUTDOWN\0", CancellationToken.None); } catch (Exception e) when (e is SocketException or IOException) { }
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try { await _clamd.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException) { _clamd.Kill(entireProcessTree: true); await _clamd.WaitForExitAsync(); }
        _clamd.Dispose();
        TryDelete(_tempDir);
    }
}
