using System.Diagnostics;
using System.Text;

namespace VirusScanner.Core;

public sealed record ProcessResult(int ExitCode, string StdOut, string StdErr, bool TimedOut, bool InJob = false);

public static class ProcessRunner
{
    public static async Task<ProcessResult> RunAsync(string exe, IReadOnlyList<string> args, TimeSpan timeout,
        CancellationToken ct, string? workDir = null, Encoding? outputEncoding = null)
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
        var outTask = p.StandardOutput.ReadToEndAsync(CancellationToken.None);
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
}
