namespace VirusScanner.Core.Tests;

public class AppPathsTests
{
    [Fact]
    public void AppPaths_Subfolders_UnderRoot()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        Assert.Equal(Path.Combine(t.Path, "quarantine"), p.Quarantine);
        Assert.Equal(Path.Combine(t.Path, "data", "intel"), p.Intel);
        Assert.Equal(Path.Combine(t.Path, "data", "logs"), p.Logs);
        Assert.Equal(Path.Combine(t.Path, "engines"), p.Engines);
    }

    [Fact]
    public void EnsureCreated_CreatesAllFolders()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        foreach (var d in new[] { p.Engines, p.Rules, p.Quarantine, p.Reports, p.Data, p.Logs, p.Intel })
            Assert.True(Directory.Exists(d), d);
    }
}
