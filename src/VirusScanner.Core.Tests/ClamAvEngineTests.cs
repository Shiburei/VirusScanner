using System.Diagnostics;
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
}
