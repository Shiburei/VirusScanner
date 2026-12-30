using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;

namespace VirusScanner.Core.Remediation;

public sealed record QuarantineItem(Guid Id, string OriginalPath, string Sha256, string ThreatName, DateTimeOffset QuarantinedAt,
    string? Sddl, bool PendingDeleteOnReboot);

/// <summary>
/// Moves files into quarantine\{id}.qbin as [nonce 12][tag 16][AES-256-GCM ciphertext].
/// The key is fixed and public: the goal is that the file cannot run and other AVs do not re-detect it, not secrecy.
/// shortcut: whole file is held in memory; fine up to a few hundred MB, stream it if huge files must be quarantined.
/// </summary>
public sealed class Quarantine(AppPaths p, PendingDeletes? pendingDeletes = null)
{
    /// <summary>The largest array .NET allows, less nonce and tag.</summary>
    static readonly long MaxSize = Array.MaxLength - 28;
    static readonly string EventLogs = Path.Combine(Environment.SystemDirectory, "winevt", "Logs") + "\\";
    readonly PendingDeletes _pending = pendingDeletes ?? new();
    static readonly byte[] Key = SHA256.HashData(Encoding.ASCII.GetBytes("VirusScanner-quarantine-v1"));

    string Blob(Guid id) => Path.Combine(p.Quarantine, id + ".qbin");
    string Meta(Guid id) => Path.Combine(p.Quarantine, id + ".json");

    public QuarantineItem Add(string path, string threatName)
    {
        Directory.CreateDirectory(p.Quarantine);
        path = Path.GetFullPath(path);
        // Always in use, so only the restart would delete it, with everything Windows has logged until then.
        if (path.StartsWith(EventLogs, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Bu bir Windows olay günlüğü; çalıştırılamaz ve silinirse kayıtlar kaybolur. Karantinaya alınmadı. Bir daha listelenmesin istersen klasörünü Ayarlar'dan hariç tut.");
        byte[] plain;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            if (fs.Length > MaxSize) throw new IOException("Dosya karantina için çok büyük (sınır yaklaşık 2 GB); dosyaya dokunulmadı.");
            plain = new byte[fs.Length];
            fs.ReadExactly(plain);
        }
        var sha = Convert.ToHexString(SHA256.HashData(plain)).ToLowerInvariant();
        string? sddl = null;
        try { sddl = new FileInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access); }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException) { }

        var id = Guid.NewGuid();
        var item = new QuarantineItem(id, path, sha, threatName, DateTimeOffset.Now, sddl, false);
        try
        {
            File.WriteAllBytes(Blob(id), Encrypt(plain));
            // Verify and record before touching the original: a quarantine that cannot be restored would be data loss.
            var check = Convert.ToHexString(SHA256.HashData(Decrypt(File.ReadAllBytes(Blob(id))))).ToLowerInvariant();
            if (check != sha) throw new IOException("Karantina doğrulaması başarısız; dosyaya dokunulmadı.");
            JsonStore.Save(Meta(id), item);
        }
        catch { Delete(id); throw; }

        try { File.SetAttributes(path, FileAttributes.Normal); File.Delete(path); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (!MoveFileEx(path, null, MOVEFILE_DELAY_UNTIL_REBOOT))
            {
                Delete(id);
                throw new IOException($"Dosya silinemedi ve yeniden başlatmada silinmek üzere işaretlenemedi: {e.Message}");
            }
            item = item with { PendingDeleteOnReboot = true };
            JsonStore.Save(Meta(id), item);
        }
        return item;
    }

    public IReadOnlyList<QuarantineItem> List()
    {
        if (!Directory.Exists(p.Quarantine)) return [];
        return Directory.GetFiles(p.Quarantine, "*.json")
            .Select(f => JsonStore.Load<QuarantineItem?>(f, () => null))
            .OfType<QuarantineItem>()
            .Where(i => File.Exists(Blob(i.Id)))
            .OrderByDescending(i => i.QuarantinedAt).ToList();
    }

    /// <summary>
    /// Restores to the original path, or "name (geri yüklendi).ext" if something else already lives there. Returns the path of the file.
    /// A file that was in use may still be there, waiting to be deleted at the next restart; that is cancelled.
    /// </summary>
    public string Restore(Guid id)
    {
        var item = JsonStore.Load<QuarantineItem?>(Meta(id), () => null) ?? throw new FileNotFoundException("Karantina kaydı yok", Meta(id));
        var plain = Decrypt(File.ReadAllBytes(Blob(id)));
        if (_pending.Contains(item.OriginalPath))
        {
            _pending.Cancel(item.OriginalPath);
            foreach (var i in List().Where(i => i.PendingDeleteOnReboot && i.OriginalPath.Equals(item.OriginalPath, StringComparison.OrdinalIgnoreCase)))
                JsonStore.Save(Meta(i.Id), i with { PendingDeleteOnReboot = false });
        }
        var intact = HasContent(item.OriginalPath, item.Sha256);
        var target = intact ? item.OriginalPath : FreeName(item.OriginalPath);
        if (!intact)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.WriteAllBytes(target, plain);
            if (item.Sddl != null)
            {
                try
                {
                    var sec = new FileSecurity();
                    sec.SetSecurityDescriptorSddlForm(item.Sddl, AccessControlSections.Access);
                    new FileInfo(target).SetAccessControl(sec);
                }
                catch (Exception e) when (e is UnauthorizedAccessException or IOException or ArgumentException or PrivilegeNotHeldException) { /* bytes are back; ACL is best effort */ }
            }
        }
        File.Delete(Blob(id));
        File.Delete(Meta(id));
        return target;
    }

    public void Delete(Guid id)
    {
        if (File.Exists(Blob(id))) File.Delete(Blob(id));
        if (File.Exists(Meta(id))) File.Delete(Meta(id));
    }

    /// <summary>False also when the file cannot be read.</summary>
    static bool HasContent(string path, string sha256)
    {
        try { return File.Exists(path) && Analysis.FileFacts.Sha256Of(path) == sha256; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    static string FreeName(string path)
    {
        if (!File.Exists(path)) return path;
        var dir = Path.GetDirectoryName(path)!;
        var stem = Path.GetFileNameWithoutExtension(path);
        var ext = Path.GetExtension(path);
        var cand = Path.Combine(dir, $"{stem} (geri yüklendi){ext}");
        for (int i = 2; File.Exists(cand); i++) cand = Path.Combine(dir, $"{stem} (geri yüklendi) ({i}){ext}");
        return cand;
    }

    static byte[] Encrypt(byte[] plain)
    {
        var res = new byte[12 + 16 + plain.Length];
        var nonce = res.AsSpan(0, 12);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(Key, 16);
        aes.Encrypt(nonce, plain, res.AsSpan(28), res.AsSpan(12, 16));
        return res;
    }

    static byte[] Decrypt(byte[] blob)
    {
        const string damaged = "Karantina dosyası bozuk; geri yüklenemiyor.";
        if (blob.Length < 28) throw new IOException(damaged);
        var plain = new byte[blob.Length - 28];
        using var aes = new AesGcm(Key, 16);
        try { aes.Decrypt(blob.AsSpan(0, 12), blob.AsSpan(28), blob.AsSpan(12, 16), plain); }
        catch (CryptographicException e) { throw new IOException(damaged, e); }
        return plain;
    }

    const int MOVEFILE_DELAY_UNTIL_REBOOT = 0x4;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool MoveFileEx(string existing, string? newName, int flags);
}
