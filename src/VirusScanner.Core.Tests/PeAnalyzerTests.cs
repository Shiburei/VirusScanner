using System.Security.Cryptography;
using VirusScanner.Core.Analysis;

namespace VirusScanner.Core.Tests;

public class PeAnalyzerTests
{
    [Fact]
    public void Entropy_Zeros_IsZero() => Assert.Equal(0, PeAnalyzer.Entropy(new byte[4096]));

    [Fact]
    public void Entropy_Random_Above7_9() => Assert.True(PeAnalyzer.Entropy(RandomNumberGenerator.GetBytes(1 << 20)) > 7.9);

    [Fact]
    public void Analyze_Cmd_HasSectionsImportsImphash()
    {
        var pe = PeAnalyzer.Analyze(@"C:\Windows\System32\cmd.exe");
        Assert.NotNull(pe);
        Assert.Contains(pe!.Sections, s => s.Name == ".text" && s.Executable);
        Assert.Matches("^[0-9a-f]{32}$", pe.ImpHash);
        Assert.NotEmpty(pe.Imports);
        Assert.True(pe.Is64);
        Assert.False(pe.IsDll);
    }

    [Fact]
    public void Analyze_NonPe_ReturnsNull()
    {
        using var t = TestUtil.TempDir();
        File.WriteAllText(t.File("a.txt"), "merhaba dünya");
        Assert.Null(PeAnalyzer.Analyze(t.File("a.txt")));
    }
}
