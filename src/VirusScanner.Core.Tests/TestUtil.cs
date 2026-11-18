using System.Text;

namespace VirusScanner.Core.Tests;

public sealed class TempDir : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "vs-test-" + Guid.NewGuid().ToString("N"));
    public TempDir() => Directory.CreateDirectory(Path);
    public string File(string name) => System.IO.Path.Combine(Path, name);
    public void Dispose()
    {
        try { Directory.Delete(Path, true); } catch { /* test cleanup best effort */ }
    }
}

public static class TestUtil
{
    // Built at runtime so the repo never contains the EICAR string as a file.
    public const string EicarText = @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    public static TempDir TempDir() => new();

    public static string WriteEicar(string dir, string name = "eicar.com")
    {
        Directory.CreateDirectory(dir);
        var p = Path.Combine(dir, name);
        File.WriteAllBytes(p, Encoding.ASCII.GetBytes(EicarText));
        return p;
    }

    /// <summary>An exe with an embedded, valid "CN=Microsoft Corporation" signature that is not MSRT.</summary>
    public static string? FindEmbeddedMicrosoftSignedExe()
    {
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 3 };
        foreach (var root in new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) })
            foreach (var f in Directory.EnumerateFiles(root, "*.exe", opts).Take(3000))
            {
                try
                {
                    if (new FileInfo(f).Length > 5_000_000) continue;
                    if (!System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(f).Subject.StartsWith("CN=Microsoft Corporation")) continue;
                    if (Analysis.SignatureChecker.Check(f, onlineRevocation: false).Status == SignatureStatus.Valid) return f;
                }
                catch (Exception) { /* unsigned or unreadable: keep looking */ }
            }
        return null;
    }

    public static bool IsAdmin()
    {
        using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }
}
