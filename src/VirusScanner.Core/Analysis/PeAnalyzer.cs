using PeNet;

namespace VirusScanner.Core.Analysis;

public sealed record PeSection(string Name, long RawSize, double Entropy, bool Executable);

public sealed record PeInfo(bool Is64, bool IsDll, bool IsDotNet, DateTimeOffset? CompiledAt, string? ImpHash,
    IReadOnlyList<PeSection> Sections, IReadOnlyList<string> Imports, IReadOnlyList<string> SuspiciousImports,
    IReadOnlyDictionary<string, string> VersionInfo);

public static class PeAnalyzer
{
    public static readonly IReadOnlySet<string> SuspiciousApis = new HashSet<string>(StringComparer.Ordinal)
    {
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "ZwUnmapViewOfSection",
        "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "URLDownloadToFileA", "URLDownloadToFileW",
        "QueueUserAPC", "SetThreadContext",
    };

    const uint ImageScnMemExecute = 0x20000000;

    public static PeInfo? Analyze(string path)
    {
        try
        {
            if (!PeFile.TryParse(path, out var pe) || pe is null) return null;
            var raw = File.ReadAllBytes(path);

            var sections = (pe.ImageSectionHeaders ?? []).Select(s =>
            {
                long start = s.PointerToRawData, len = Math.Min(s.SizeOfRawData, Math.Max(0, raw.Length - start));
                var ent = len > 0 ? Entropy(raw.AsSpan((int)start, (int)len)) : 0;
                return new PeSection(s.Name.TrimEnd('\0'), s.SizeOfRawData, Math.Round(ent, 2), ((uint)s.Characteristics & ImageScnMemExecute) != 0);
            }).ToList();

            var imports = (pe.ImportedFunctions ?? []).Where(f => f.Name != null)
                .Select(f => $"{f.DLL}!{f.Name}").Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var suspicious = (pe.ImportedFunctions ?? []).Where(f => f.Name != null && SuspiciousApis.Contains(f.Name!))
                .Select(f => f.Name!).Distinct().ToList();

            var ts = pe.ImageNtHeaders?.FileHeader.TimeDateStamp ?? 0;
            DateTimeOffset? compiled = ts == 0 ? null : DateTimeOffset.FromUnixTimeSeconds(ts);

            var vi = new Dictionary<string, string>();
            try
            {
                var st = pe.Resources?.VsVersionInfo?.StringFileInfo?.StringTable?.FirstOrDefault();
                if (st != null)
                {
                    void Put(string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) vi[k] = v!; }
                    Put("CompanyName", st.CompanyName); Put("FileDescription", st.FileDescription); Put("FileVersion", st.FileVersion);
                    Put("ProductName", st.ProductName); Put("OriginalFilename", st.OriginalFilename); Put("LegalCopyright", st.LegalCopyright);
                }
            }
            catch (Exception) { /* malformed resources are common in malware; version info is optional */ }

            return new PeInfo(pe.Is64Bit, pe.IsDll, pe.IsDotNet, compiled, pe.ImpHash, sections, imports, suspicious, vi);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            return null;
        }
    }

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0;
        Span<long> counts = stackalloc long[256];
        foreach (var b in data) counts[b]++;
        double e = 0, n = data.Length;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            var p = c / n;
            e -= p * Math.Log2(p);
        }
        return e;
    }
}
