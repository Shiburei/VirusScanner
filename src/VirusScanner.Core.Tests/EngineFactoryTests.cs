using VirusScanner.Core.Engines;

namespace VirusScanner.Core.Tests;

[Trait("Category", "Integration")]
public class EngineFactoryTests
{
    [Fact]
    public async Task Start_WithoutCompiledRules_ClamOnly_ReportsYaraMissing()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        await using var set = await EngineFactory.StartFileEnginesAsync(p, CancellationToken.None);
        Assert.Equal(["ClamAV"], set.Engines.Select(e => e.Name));
        Assert.Contains(set.Missing, m => m.Contains("YARA"));
    }

    [Fact]
    public async Task Start_WithCompiledRules_IncludesYara()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        File.WriteAllText(t.File("r.yar"), "rule x { condition: false }");
        await YaraEngine.CompileAsync(EngineLocator.YaracExe()!, [t.File("r.yar")], EngineFactory.CompiledRulesPath(p), CancellationToken.None);
        await using var set = await EngineFactory.StartFileEnginesAsync(p, CancellationToken.None);
        Assert.Equal(["ClamAV", "YARA"], set.Engines.Select(e => e.Name));
        Assert.Empty(set.Missing);
    }
}
