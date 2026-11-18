using System.Text;
using VirusScanner.Core.VirusTotal;

namespace VirusScanner.Core.Tests;

public class ApiKeyStoreTests
{
    [Fact]
    public void ApiKeyStore_RoundTrip_FileIsNotPlaintext()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        var s = new ApiKeyStore(p);
        Assert.Null(s.Load());
        s.Save("abc123secretkey");
        Assert.Equal("abc123secretkey", s.Load());
        var raw = File.ReadAllBytes(Path.Combine(p.Data, "vt.key"));
        Assert.DoesNotContain("abc123secretkey", Encoding.UTF8.GetString(raw));
        Assert.DoesNotContain("abc123secretkey", Encoding.Unicode.GetString(raw));
        s.Delete();
        Assert.Null(s.Load());
    }
}
