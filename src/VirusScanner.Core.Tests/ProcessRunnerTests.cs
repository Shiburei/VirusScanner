using System.Diagnostics;

namespace VirusScanner.Core.Tests;

public class ProcessRunnerTests
{
    [Fact]
    public async Task Runner_CapturesStdout()
    {
        var r = await ProcessRunner.RunAsync("cmd.exe", ["/c", "echo merhaba"], TimeSpan.FromSeconds(10), CancellationToken.None);
        Assert.Equal(0, r.ExitCode);
        Assert.Contains("merhaba", r.StdOut);
        Assert.False(r.TimedOut);
    }

    [Fact]
    public async Task Runner_Timeout_KillsTree()
    {
        var before = Process.GetProcessesByName("PING").Select(p => p.Id).ToHashSet();
        var sw = Stopwatch.StartNew();
        var r = await ProcessRunner.RunAsync("cmd.exe", ["/c", "ping -n 30 127.0.0.1"], TimeSpan.FromSeconds(1), CancellationToken.None);
        Assert.True(r.TimedOut);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10));
        await Task.Delay(500);
        Assert.DoesNotContain(Process.GetProcessesByName("PING"), p => !before.Contains(p.Id));
    }
}
