using System.IO.Compression;
using System.Text;

namespace VirusScanner.Core.Analysis;

public sealed record ArchiveEntry(string Name, long Size, bool Encrypted);

public sealed record ContainerInfo(IReadOnlyList<ArchiveEntry> Entries, bool HasEncryptedEntries, bool HasMacros,
    int PdfJavaScript, int PdfAutoAction, int PdfLaunch, int PdfEmbeddedFiles);

public static class ContainerInspector
{
    static readonly HashSet<string> ZipTypes = ["zip", "docx", "xlsx", "pptx"];
    public static bool IsZipLike(string type) => ZipTypes.Contains(type);

    public static ContainerInfo? Inspect(string path, string detectedType)
    {
        try
        {
            if (IsZipLike(detectedType)) return InspectZip(path);
            if (detectedType == "ole")
            {
                // shortcut: byte search for the VBA project stream name, no OLE parsing; obfuscated containers can hide it (upgrade: OpenMcdf).
                var hasVba = IndexOf(File.ReadAllBytes(path), Encoding.Unicode.GetBytes("_VBA_PROJECT")) >= 0;
                return new([], false, hasVba, 0, 0, 0, 0);
            }
            if (detectedType == "pdf")
            {
                // shortcut: raw token counts; hex-escaped names like /J#61vaScript are missed (upgrade: real PDF parser).
                var text = Encoding.Latin1.GetString(File.ReadAllBytes(path));
                return new([], false, false,
                    Count(text, "/JavaScript") + Count(text, "/JS"),
                    Count(text, "/OpenAction") + Count(text, "/AA"),
                    Count(text, "/Launch"),
                    Count(text, "/EmbeddedFile"));
            }
            return null;
        }
        catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    static ContainerInfo InspectZip(string path)
    {
        using var z = ZipFile.OpenRead(path);
        var entries = z.Entries.Where(e => e.Name.Length > 0)
            .Select(e => new ArchiveEntry(e.FullName, e.Length, e.IsEncrypted)).ToList();
        var macros = entries.Any(e => e.Name.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase));
        return new(entries, entries.Any(e => e.Encrypted), macros, 0, 0, 0, 0);
    }

    /// <summary>Extracts depth-1 entries for scanning. Names are flattened (zip-slip safe) and prefixed with their index.</summary>
    public static IReadOnlyList<string> ExtractForScan(string zipPath, string destDir, long maxEntryBytes = 50_000_000)
    {
        Directory.CreateDirectory(destDir);
        var root = Path.GetFullPath(destDir) + Path.DirectorySeparatorChar;
        var result = new List<string>();
        using var z = ZipFile.OpenRead(zipPath);
        int i = 0;
        foreach (var e in z.Entries)
        {
            var name = Path.GetFileName(e.FullName.Replace('\\', '/').Split('/').Last());
            if (name.Length == 0 || e.IsEncrypted || e.Length > maxEntryBytes) continue;
            var target = Path.GetFullPath(Path.Combine(root, $"{i++}_{name}"));
            if (!target.StartsWith(root, StringComparison.OrdinalIgnoreCase)) continue;
            try { e.ExtractToFile(target, overwrite: true); result.Add(target); }
            catch (InvalidDataException) { /* unsupported compression: skip entry */ }
        }
        return result;
    }

    /// <summary>Original entry name of a file produced by ExtractForScan.</summary>
    public static string EntryNameOf(string extracted)
    {
        var n = Path.GetFileName(extracted);
        var us = n.IndexOf('_');
        return us > 0 ? n[(us + 1)..] : n;
    }

    static int Count(string text, string token)
    {
        int c = 0, i = 0;
        while ((i = text.IndexOf(token, i, StringComparison.Ordinal)) >= 0)
        {
            int end = i + token.Length;
            if (end >= text.Length || !char.IsLetterOrDigit(text[end])) c++;
            i = end;
        }
        return c;
    }

    static int IndexOf(byte[] hay, byte[] needle) => hay.AsSpan().IndexOf(needle);
}
