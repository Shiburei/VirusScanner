using System.Diagnostics;
using System.IO.Compression;
using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Tests;

public sealed class ClamFixture : IAsyncLifetime
{
    public TempDir Root { get; } = TestUtil.TempDir();
    public ClamAvEngine Engine { get; private set; } = null!;

    public async ValueTask InitializeAsync()
    {
        var p = new AppPaths(Root.Path);
        p.EnsureCreated();
        Engine = await ClamAvEngine.StartAsync(p, EngineLocator.ClamAvDir()!, CancellationToken.None);
    }

    public async ValueTask DisposeAsync()
    {
        await Engine.DisposeAsync();
        Root.Dispose();
    }
}

[Trait("Category", "Integration")]
public class ClamAvEngineTests(ClamFixture fx) : IClassFixture<ClamFixture>
{
    [Fact]
    public async Task Eicar_Found()
    {
        using var t = TestUtil.TempDir();
        var f = TestUtil.WriteEicar(t.Path);
        var d = Assert.Single(await fx.Engine.ScanFilesAsync([f], CancellationToken.None));
        Assert.Contains("Eicar", d.ThreatName);
        Assert.True(d.IsDefinitive);
        Assert.Equal(f, d.Target);
    }

    [Fact]
    public async Task Eicar_InTurkishPath_Found()
    {
        using var t = TestUtil.TempDir();
        var f = TestUtil.WriteEicar(Path.Combine(t.Path, "Şüpheli Klasör ğüı"), "ö ç.com");
        var d = Assert.Single(await fx.Engine.ScanFilesAsync([f], CancellationToken.None));
        Assert.Equal(f, d.Target);
    }

    [Fact]
    public async Task CleanFile_NoDetection()
    {
        Assert.Empty(await fx.Engine.ScanFilesAsync([@"C:\Windows\System32\cmd.exe"], CancellationToken.None));
    }

    [Fact]
    public async Task ArchiveOverALimit_IsIncomplete_NotClean_AndStillFindsAThreat()
    {
        using var t = TestUtil.TempDir();
        string Zip(string name, bool eicar)
        {
            var path = t.File(name);
            using var z = ZipFile.Open(path, ZipArchiveMode.Create);
            if (eicar) z.CreateEntryFromFile(TestUtil.WriteEicar(t.File("src")), "a.com");
            for (int i = 0; i < 10_050; i++) using (var w = new StreamWriter(z.CreateEntry($"f{i}.txt").Open())) w.Write(i); // clamd's MaxFiles is 10,000
            return path;
        }
        var incomplete = new System.Collections.Concurrent.ConcurrentBag<IncompleteScan>();
        Assert.Empty(await fx.Engine.ScanFilesAsync([Zip("many.zip", false)], CancellationToken.None, incomplete.Add));
        Assert.True(Assert.Single(incomplete).HitLimit);
        Assert.Contains("Eicar", Assert.Single(await fx.Engine.ScanFilesAsync([Zip("bad.zip", true)], CancellationToken.None, incomplete.Add)).ThreatName);
    }

    [Fact]
    public async Task LockedFile_DoesNotFailTheBatch()
    {
        using var t = TestUtil.TempDir();
        var eicar = TestUtil.WriteEicar(t.Path);
        var locked = t.File("locked.txt");
        File.WriteAllText(locked, "x");
        using var hold = new FileStream(locked, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var incomplete = new System.Collections.Concurrent.ConcurrentBag<IncompleteScan>();
        Assert.Single(await fx.Engine.ScanFilesAsync([locked, eicar], CancellationToken.None, incomplete.Add));
        Assert.Equal((locked, false), (Assert.Single(incomplete).Path, incomplete.First().HitLimit));
    }

    [Fact]
    public async Task Dispose_StopsClamd()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        var e = await ClamAvEngine.StartAsync(p, EngineLocator.ClamAvDir()!, CancellationToken.None);
        var pid = e.ProcessId;
        await e.DisposeAsync();
        Assert.Throws<ArgumentException>(() => Process.GetProcessById(pid));
    }

    [Fact]
    public async Task Clamd_KeepsItsTempFilesOutOfTheUsersTemp_AndDeletesThem()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        await using (var e = await ClamAvEngine.StartAsync(p, EngineLocator.ClamAvDir()!, CancellationToken.None))
        {
            Assert.Contains("TemporaryDirectory " + ClamAvEngine.TempRoot(p), File.ReadAllText(Path.Combine(p.Data, "clamd.conf")));
            var mine = Assert.Single(Directory.GetDirectories(ClamAvEngine.TempRoot(p)));
            var wrote = false;
            using var w = new FileSystemWatcher(mine) { IncludeSubdirectories = true, EnableRaisingEvents = true };
            w.Created += (_, _) => Volatile.Write(ref wrote, true);
            await e.ScanFilesAsync([@"C:\Windows\System32\cmd.exe"], CancellationToken.None);
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref wrote), 5000), "clamd did not use its own temp folder");
        }
        Assert.Empty(Directory.GetDirectories(ClamAvEngine.TempRoot(p)));
    }

    [Fact]
    public async Task CancelDuringStart_StopsClamd()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        using var cts = new CancellationTokenSource();
        var start = ClamAvEngine.StartAsync(p, EngineLocator.ClamAvDir()!, cts.Token);
        var log = Path.Combine(p.Logs, "clamd.log");
        Assert.True(SpinWait.SpinUntil(() => File.Exists(log), 20_000));
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => start);
        File.Delete(log); // fails while a clamd still has it open
        Assert.Empty(Directory.GetDirectories(ClamAvEngine.TempRoot(p)));
    }
}

public class ClamAvConnectTests
{
    [Fact]
    public async Task Connect_TriesAgain_WhenTheFirstAttemptFails()
    {
        var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        l.Start();
        var port = ((System.Net.IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        await Assert.ThrowsAsync<System.Net.Sockets.SocketException>(() => new System.Net.Sockets.TcpClient().ConnectAsync(System.Net.IPAddress.Loopback, port));
        var connect = ClamAvEngine.ConnectAsync(port, CancellationToken.None);
        await Task.Delay(2500); // Windows itself keeps trying a refused loopback port for about two seconds
        l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, port); // the old one would pick a new port
        l.Start();
        try { using var c = await connect; Assert.True(c.Connected); }
        finally { l.Stop(); }
    }
}
