using System.IO.Compression;
using System.Text;
using VirusScanner.Core.Analysis;

namespace VirusScanner.Core.Tests;

public class FileFactsTests
{
    static byte[] FakePe() { var b = new byte[512]; Random.Shared.NextBytes(b); b[0] = (byte)'M'; b[1] = (byte)'Z'; return b; }

    [Fact]
    public void Hash_Eicar_KnownSha256()
    {
        using var t = TestUtil.TempDir();
        var f = FileFacts.Compute(TestUtil.WriteEicar(t.Path));
        Assert.Equal("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", f.Sha256);
        Assert.Equal("44d88612fea8a8f36de82e1278abb02f", f.Md5);
        Assert.Equal(68, f.Size);
    }

    [Fact]
    public void DetectType_PeWithPdfExtension_Mismatch()
    {
        using var t = TestUtil.TempDir();
        File.WriteAllBytes(t.File("fatura.pdf"), FakePe());
        var f = FileFacts.Compute(t.File("fatura.pdf"));
        Assert.Equal("pe", f.DetectedType);
        Assert.True(f.ExtensionMismatch);
        Assert.Contains("pdf", f.MismatchReason!);
    }

    [Theory]
    [InlineData("fatura.pdf.exe")]
    [InlineData("abc\u202Efdp.exe")]
    public void DoubleExtensionOrRlo_Mismatch(string name)
    {
        using var t = TestUtil.TempDir();
        File.WriteAllBytes(t.File(name), FakePe());
        Assert.True(FileFacts.Compute(t.File(name)).ExtensionMismatch);
    }

    [Theory]
    [InlineData("skia.win32-x64-msvc.node")] // Node.js native module (a DLL)
    [InlineData("_ssl.pyd")]                  // Python extension module (a DLL)
    [InlineData("Windows.Foundation.winmd")]
    public void NativeModuleExtensions_AreNotMismatch(string name) =>
        Assert.False(FileFacts.ExtensionCheck(name, "pe").Mismatch);

    [Fact]
    public void DoubleExtensionLnk_CountsOnlyWhenItIsAShortcut()
    {
        Assert.True(FileFacts.ExtensionCheck("fatura.pdf.lnk", "lnk").Mismatch);
        Assert.False(FileFacts.ExtensionCheck("mapimage.png.lnk", "unknown").Mismatch); // a text file from a game mod
    }

    [Fact]
    public void RealExe_NoMismatch()
    {
        var f = FileFacts.Compute(@"C:\Windows\System32\cmd.exe");
        Assert.Equal("pe", f.DetectedType);
        Assert.False(f.ExtensionMismatch);
    }

    [Fact]
    public void Strings_ExtractsUrlIpRegistry()
    {
        using var t = TestUtil.TempDir();
        using (var fs = File.Create(t.File("s.bin")))
        {
            fs.Write(new byte[] { 0, 1, 2 });
            fs.Write(Encoding.ASCII.GetBytes("download http://evil.example/x now\0"));
            fs.Write(Encoding.Unicode.GetBytes("connect 45.33.12.9\0"));
            fs.Write(Encoding.ASCII.GetBytes("loop 127.0.0.1\0"));
            fs.Write(Encoding.Unicode.GetBytes(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run" + "\0"));
        }
        var f = FileFacts.Compute(t.File("s.bin"));
        Assert.Contains("http://evil.example/x", f.Urls);
        Assert.Contains("45.33.12.9", f.Ips);
        Assert.DoesNotContain("127.0.0.1", f.Ips);
        Assert.Contains(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", f.RegistryPaths);
    }

    [Fact]
    public void Docx_Detected()
    {
        using var t = TestUtil.TempDir();
        using (var z = ZipFile.Open(t.File("a.docx"), ZipArchiveMode.Create))
        {
            z.CreateEntry("[Content_Types].xml");
            z.CreateEntry("word/document.xml");
        }
        var f = FileFacts.Compute(t.File("a.docx"));
        Assert.Equal("docx", f.DetectedType);
        Assert.False(f.ExtensionMismatch);
    }
}
