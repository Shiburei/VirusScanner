using System.Security.Cryptography;
using VirusScanner.Core.Analysis;

namespace VirusScanner.Core.Tests;

public class PeAnalyzerTests
{
    [Fact]
    public void Entropy_Zeros_IsZero() => Assert.Equal(0, PeAnalyzer.Entropy(new MemoryStream(new byte[4096]), 4096));

    [Fact]
    public void Entropy_Random_Above7_9() => Assert.True(PeAnalyzer.Entropy(new MemoryStream(RandomNumberGenerator.GetBytes(1 << 20)), 1 << 20) > 7.9);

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
    public void Analyze_DoesNotLoadTheWholeFile()
    {
        using var t = TestUtil.TempDir();
        const string cmd = @"C:\Windows\System32\cmd.exe";
        var big = t.File("big.exe");
        File.Copy(cmd, big);
        using (var fs = File.OpenWrite(big)) fs.SetLength(100 << 20);
        var before = GC.GetAllocatedBytesForCurrentThread();
        var pe = PeAnalyzer.Analyze(big);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 20 << 20); // a scan looks at many programs at once, some over 300 MB
        Assert.Equivalent(PeAnalyzer.Analyze(cmd), pe);
    }

    [Fact]
    public void Analyze_NonPe_ReturnsNull()
    {
        using var t = TestUtil.TempDir();
        File.WriteAllText(t.File("a.txt"), "merhaba dünya");
        Assert.Null(PeAnalyzer.Analyze(t.File("a.txt")));
    }
}
