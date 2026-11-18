using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Tests;

public class EngineLocatorTests
{
    [Fact, Trait("Category", "Integration")]
    public void Locator_FindsInstalledTools()
    {
        Assert.NotNull(EngineLocator.ClamAvDir());
        Assert.True(File.Exists(Path.Combine(EngineLocator.ClamAvDir()!, "clamd.exe")));
        Assert.NotNull(EngineLocator.YaraExe());
        Assert.NotNull(EngineLocator.YaracExe());
        Assert.NotNull(EngineLocator.Nmap());
    }

    [Fact]
    public void InEngines_PicksHighestVersion()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        File.Copy(@"C:\Program Files\dotnet\dotnet.exe", Path.Combine(p.Engines, "tool-a.exe"));
        File.Copy(@"C:\Windows\System32\cmd.exe", Path.Combine(p.Engines, "tool-b.exe"));
        Assert.Equal(Path.Combine(p.Engines, "tool-b.exe"), EngineLocator.InEngines(p, "tool-*.exe"));
        Assert.Null(EngineLocator.InEngines(p, "yok-*.exe"));
    }
}
