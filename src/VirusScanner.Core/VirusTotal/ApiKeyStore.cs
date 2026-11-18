using System.Security.Cryptography;
using System.Text;

namespace VirusScanner.Core.VirusTotal;

/// <summary>VirusTotal API key encrypted with DPAPI (current user) in data\vt.key.</summary>
public sealed class ApiKeyStore(AppPaths p)
{
    string FilePath => Path.Combine(p.Data, "vt.key");

    public string? Load()
    {
        try
        {
            if (!File.Exists(FilePath)) return null;
            var plain = ProtectedData.Unprotect(File.ReadAllBytes(FilePath), null, DataProtectionScope.CurrentUser);
            var key = Encoding.UTF8.GetString(plain).Trim();
            return key.Length > 0 ? key : null;
        }
        catch (CryptographicException) { return null; }
    }

    public void Save(string key)
    {
        Directory.CreateDirectory(p.Data);
        File.WriteAllBytes(FilePath, ProtectedData.Protect(Encoding.UTF8.GetBytes(key.Trim()), null, DataProtectionScope.CurrentUser));
    }

    public void Delete()
    {
        if (File.Exists(FilePath)) File.Delete(FilePath);
    }
}
