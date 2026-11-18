using System.Diagnostics;
using System.Text;

namespace VirusScanner.Core;

public sealed record ProcessResult(int ExitCode, string StdOut, string StdErr, bool TimedOut, bool InJob = false);

public static class ProcessRunner
{
    public static async Task<ProcessResult> RunAsync(string exe, IReadOnlyList<string> args, TimeSpan timeout,
        CancellationToken ct, string? workDir = null, Encoding? outputEncoding = null, Action<string>? onOutput = null)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = outputEncoding, StandardErrorEncoding = outputEncoding,
            WorkingDirectory = workDir ?? "",
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var p = Process.Start(psi) ?? throw new InvalidOperationException($"{exe} başlatılamadı");
        var inJob = ChildProcessJob.Add(p);
        var outTask = onOutput is null ? p.StandardOutput.ReadToEndAsync(CancellationToken.None) : Pump(p.StandardOutput, onOutput);
        var errTask = p.StandardError.ReadToEndAsync(CancellationToken.None);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        bool timedOut = false;
        try { await p.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException)
        {
            timedOut = !ct.IsCancellationRequested;
            try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            await p.WaitForExitAsync(CancellationToken.None);
            if (!timedOut) throw;
        }
        return new ProcessResult(p.ExitCode, await outTask, await errTask, timedOut, inJob);
    }

    /// <summary>Hands each \r- or \n-terminated piece to <paramref name="on"/> as it arrives (progress bars redraw with \r).
    /// StdOut stays empty: progress output runs to megabytes and the caller has consumed it.</summary>
    static async Task<string> Pump(StreamReader r, Action<string> on)
    {
        var buf = new char[4096];
        var seg = new StringBuilder();
        for (int n; (n = await r.ReadAsync(buf, CancellationToken.None)) > 0;)
            for (int i = 0; i < n; i++)
                if (buf[i] is '\r' or '\n') { if (seg.Length > 0) { on(seg.ToString()); seg.Clear(); } }
                else seg.Append(buf[i]);
        if (seg.Length > 0) on(seg.ToString());
        return "";
    }
}
