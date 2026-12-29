using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace VirusScanner.Core.Analysis;

public sealed record FileFacts(string Path, long Size, string Md5, string Sha1, string Sha256, string DetectedType,
    bool ExtensionMismatch, string? MismatchReason, IReadOnlyList<string> Urls, IReadOnlyList<string> Ips,
    IReadOnlyList<string> RegistryPaths)
{
    const int StringScanBytes = 20 * 1024 * 1024;
    const int MaxItems = 100;

    static readonly HashSet<string> PeExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi", ".mui", ".ax",
          ".node", ".pyd", ".winmd" }; // native modules of Node.js / Python and WinRT metadata are PE files by design

    // An exe with one of these is dressed up as something harmless to open; with any other extension it is mostly a plugin or a data file.
    static readonly HashSet<string> HarmlessExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".odt", ".ods", ".odp", ".txt", ".csv", ".log", ".htm", ".html", ".xml", ".json",
          ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".ico", ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wav", ".flac", ".zip", ".rar", ".7z" };

    static readonly Regex DoubleExt = new(@"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|mp[34]|zip)\.(exe|scr|com|bat|cmd|js|jse|vbs|vbe|hta|ps1|lnk)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    static readonly Regex UrlRx = new(@"https?://[^\s""'<>]{4,200}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    static readonly Regex IpRx = new(@"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])", RegexOptions.CultureInvariant);
    static readonly Regex RegRx = new(@"(HKEY_[A-Z_]+|HKLM\\|HKCU\\).*", RegexOptions.CultureInvariant);

    public static FileFacts Compute(string path, bool extractStrings = true)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var (md5, sha1, sha256) = Hash(fs);
        fs.Position = 0;
        var head = new byte[16];
        int n = fs.Read(head);
        var type = DetectType(head.AsSpan(0, n), () => ZipEntryNames(path));
        var (mismatch, reason) = ExtensionCheck(path, type);

        List<string> urls = [], ips = [], regs = [];
        if (extractStrings)
        {
            fs.Position = 0;
            var buf = new byte[(int)Math.Min(fs.Length, StringScanBytes)];
            fs.ReadExactly(buf);
            ExtractStrings(buf, urls, ips, regs);
        }
        return new FileFacts(path, fs.Length, md5, sha1, sha256, type, mismatch, reason, urls, ips, regs);
    }

    public static (string Md5, string Sha1, string Sha256) Hash(Stream s)
    {
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[1 << 20];
        int n;
        while ((n = s.Read(buf)) > 0)
        {
            md5.AppendData(buf, 0, n); sha1.AppendData(buf, 0, n); sha256.AppendData(buf, 0, n);
        }
        return (Hex(md5.GetHashAndReset()), Hex(sha1.GetHashAndReset()), Hex(sha256.GetHashAndReset()));
    }

    public static string Sha256Of(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Hex(SHA256.HashData(fs));
    }

    static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    public static string DetectType(ReadOnlySpan<byte> head, Func<IReadOnlyList<string>>? zipEntryNames = null)
    {
        var h = head.ToArray();
        bool S(params byte[] m) => h.Length >= m.Length && h.AsSpan(0, m.Length).SequenceEqual(m);
        if (S((byte)'M', (byte)'Z')) return "pe";
        if (S(0x50, 0x4B, 0x03, 0x04))
        {
            var names = SafeNames(zipEntryNames);
            if (names.Contains("[Content_Types].xml"))
            {
                if (names.Any(x => x.StartsWith("word/"))) return "docx";
                if (names.Any(x => x.StartsWith("xl/"))) return "xlsx";
                if (names.Any(x => x.StartsWith("ppt/"))) return "pptx";
            }
            return "zip";
        }
        if (S(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)) return "ole";
        if (S((byte)'%', (byte)'P', (byte)'D', (byte)'F')) return "pdf";
        if (S((byte)'7', (byte)'z', 0xBC, 0xAF, 0x27, 0x1C)) return "7z";
        if (S((byte)'R', (byte)'a', (byte)'r', (byte)'!')) return "rar";
        if (S(0x7F, (byte)'E', (byte)'L', (byte)'F')) return "elf";
        if (S(0x89, (byte)'P', (byte)'N', (byte)'G')) return "png";
        if (S(0xFF, 0xD8, 0xFF)) return "jpeg";
        if (S((byte)'G', (byte)'I', (byte)'F', (byte)'8')) return "gif";
        if (S(0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00)) return "lnk";
        if (S((byte)'#', (byte)'!')) return "script";
        return "unknown";
    }

    static IReadOnlyList<string> SafeNames(Func<IReadOnlyList<string>>? f)
    {
        try { return f?.Invoke() ?? []; } catch (InvalidDataException) { return []; } catch (IOException) { return []; }
    }

    static IReadOnlyList<string> ZipEntryNames(string path)
    {
        using var z = ZipFile.OpenRead(path);
        return z.Entries.Select(e => e.FullName).ToList();
    }

    public static (bool Mismatch, string? Reason) ExtensionCheck(string path, string type)
    {
        var name = System.IO.Path.GetFileName(path);
        if (name.Contains('‮')) return (true, "dosya adında sağdan-sola (RLO) karakteri var");
        var ext = System.IO.Path.GetExtension(name);
        // Windows cannot open a ".lnk" that is not a shortcut inside; game mods ship thousands of text files named "image.png.lnk".
        if (DoubleExt.IsMatch(name) && (type == "lnk" || !ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase))) return (true, $"çift uzantı: {name}");
        if (type == "pe" && !PeExtensions.Contains(ext))
            return (true, $"içerik çalıştırılabilir (exe) ama uzantı {(ext.Length > 0 ? ext.TrimStart('.') : "yok")}");
        return (false, null);
    }

    /// <summary>Whether the name itself tries to fool the user, as opposed to a program that only has an unusual extension.</summary>
    public static bool IsDisguised(string path)
    {
        var name = System.IO.Path.GetFileName(path);
        return name.Contains('‮') || DoubleExt.IsMatch(name) || HarmlessExtensions.Contains(System.IO.Path.GetExtension(name));
    }

    static void ExtractStrings(byte[] buf, List<string> urls, List<string> ips, List<string> regs)
    {
        var seenU = new HashSet<string>(); var seenI = new HashSet<string>(); var seenR = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in AsciiStrings(buf).Concat(Utf16Strings(buf)))
        {
            if (urls.Count < MaxItems) foreach (Match m in UrlRx.Matches(s)) if (seenU.Add(m.Value) && urls.Count < MaxItems) urls.Add(m.Value);
            if (ips.Count < MaxItems) foreach (Match m in IpRx.Matches(s)) if (IsInterestingIp(m) && seenI.Add(m.Value) && ips.Count < MaxItems) ips.Add(m.Value);
            if (regs.Count < MaxItems)
            {
                var r = RegRx.Match(s);
                var v = r.Success ? r.Value.Trim() : s.Contains(@"\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase) ? s.Trim() : null;
                if (v != null && seenR.Add(v)) regs.Add(v);
            }
        }
    }

    static bool IsInterestingIp(Match m)
    {
        var o = new int[4];
        for (int i = 0; i < 4; i++) { o[i] = int.Parse(m.Groups[i + 1].Value); if (o[i] > 255) return false; }
        if (o[0] == 0 || o[0] == 127) return false;
        if (o.All(x => x == 255)) return false;
        return IPAddress.TryParse(m.Value, out _);
    }

    static bool Printable(byte b) => b is >= 0x20 and < 0x7F or (byte)'\t';

    static IEnumerable<string> AsciiStrings(byte[] buf)
    {
        int start = -1;
        for (int i = 0; i <= buf.Length; i++)
        {
            bool p = i < buf.Length && Printable(buf[i]);
            if (p && start < 0) start = i;
            else if (!p && start >= 0)
            {
                if (i - start >= 5) yield return Encoding.ASCII.GetString(buf, start, i - start);
                start = -1;
            }
        }
    }

    static IEnumerable<string> Utf16Strings(byte[] buf)
    {
        for (int align = 0; align < 2; align++)
        {
            int start = -1;
            for (int i = align; i + 1 <= buf.Length; i += 2)
            {
                bool p = i + 1 < buf.Length && Printable(buf[i]) && buf[i + 1] == 0;
                if (p && start < 0) start = i;
                else if (!p && start >= 0)
                {
                    if ((i - start) / 2 >= 5) yield return Encoding.Unicode.GetString(buf, start, i - start);
                    start = -1;
                }
            }
        }
    }
}
