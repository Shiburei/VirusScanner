using System.Security.Cryptography.X509Certificates;
using VirusScanner.Core.Analysis;

namespace VirusScanner.Core.Tests;

public class SignatureCheckerTests
{
    [Fact]
    public void Cmd_IsValid_Microsoft()
    {
        var s = SignatureChecker.Check(@"C:\Windows\System32\cmd.exe");
        Assert.Equal(SignatureStatus.Valid, s.Status);
        Assert.Contains("Microsoft", s.Signer);
    }

    [Fact]
    public void CatalogSignedFile_IsValid()
    {
        string? target = null;
        foreach (var f in Directory.EnumerateFiles(@"C:\Windows\System32", "*.dll").Take(400))
        {
            try { X509Certificate.CreateFromSignedFile(f); }
            catch (Exception) { if (new FileInfo(f).Length > 4096) { target = f; break; } }
        }
        Assert.NotNull(target);
        var s = SignatureChecker.Check(target!);
        Assert.Equal(SignatureStatus.Valid, s.Status);
        Assert.True(s.CatalogSigned, target);
        Assert.Contains("Microsoft", s.Signer);
    }

    [Fact]
    public void RandomFile_IsUnsigned()
    {
        using var t = TestUtil.TempDir();
        var b = new byte[4096]; Random.Shared.NextBytes(b); b[0] = (byte)'M'; b[1] = (byte)'Z';
        File.WriteAllBytes(t.File("r.exe"), b);
        Assert.Equal(SignatureStatus.Unsigned, SignatureChecker.Check(t.File("r.exe")).Status);
    }

    [Fact]
    public void TamperedSignedCopy_IsInvalid()
    {
        using var t = TestUtil.TempDir();
        // cmd.exe is catalog-signed; dotnet.exe carries an embedded Authenticode signature.
        var b = File.ReadAllBytes(@"C:\Program Files\dotnet\dotnet.exe");
        b[0x1000] ^= 0xFF;
        File.WriteAllBytes(t.File("dotnet.exe"), b);
        Assert.Equal(SignatureStatus.Invalid, SignatureChecker.Check(t.File("dotnet.exe")).Status);
    }
}
