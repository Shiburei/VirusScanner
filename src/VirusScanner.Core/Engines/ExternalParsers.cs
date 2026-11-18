using System.Text;
using System.Text.RegularExpressions;

namespace VirusScanner.Core.Engines;

/// <summary>Log parsers for external scanners. Clean fixtures are real logs from this machine; detection lines follow the vendors' documented format.</summary>
public static class ExternalParsers
{
    /// <summary>Reads UTF-8/UTF-16 logs; MSRT appends UTF-16LE without a BOM when read from an offset.</summary>
    public static string ReadLog(string path) => Decode(File.ReadAllBytes(path));

    public static string Decode(byte[] b)
    {
        if (b.Length >= 2 && b[0] == 0xFF && b[1] == 0xFE) return Encoding.Unicode.GetString(b, 2, b.Length - 2);
        if (b.Length >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) return Encoding.UTF8.GetString(b, 3, b.Length - 3);
        int zeros = 0, n = Math.Min(b.Length, 400);
        for (int i = 1; i < n; i += 2) if (b[i] == 0) zeros++;
        return n > 0 && zeros > n / 4 ? Encoding.Unicode.GetString(b) : Encoding.UTF8.GetString(b);
    }

    static IEnumerable<string> Lines(string s) => s.Replace("\r", "").Split('\n');

    // Real MSRT 5.146 log: "Threat Detected: X, not removed." followed by "file://…" lines; the summary repeats
    // "Found X, not removed." without paths. Older logs put the paths under "Found X".
    static readonly Regex MsrtFound = new(@"^\s*(?:Threat Detected:|Found)\s+(\S+?)[,!]?(\s|$)", RegexOptions.CultureInvariant);
    static readonly Regex Resource = new(@"file://(.+)$", RegexOptions.CultureInvariant);

    public static IReadOnlyList<Detection> Msrt(string log)
    {
        var res = new List<Detection>();
        var withPaths = new HashSet<string>();
        string? threat = null;
        bool hadResource = false;
        void Close() { if (threat != null && !hadResource && !withPaths.Contains(threat)) res.Add(new("MSRT", "MSRT", threat, true)); }
        foreach (var line in Lines(log))
        {
            var f = MsrtFound.Match(line);
            if (f.Success)
            {
                Close();
                threat = f.Groups[1].Value; // "Trojan:Win32/X.B!ml" keeps its "!ml"; a trailing "," or "!" is excluded by the regex
                hadResource = false;
                continue;
            }
            var r = Resource.Match(line);
            if (r.Success && threat != null)
            {
                res.Add(new("MSRT", r.Groups[1].Value.Trim(), threat, true));
                hadResource = true;
                withPaths.Add(threat);
            }
        }
        Close();
        return res;
    }

    static readonly Regex AdwDetected = new(@"^#\s*Detected:\s*(\d+)", RegexOptions.Multiline | RegexOptions.CultureInvariant);

    public static IReadOnlyList<Detection> AdwCleaner(string log)
    {
        var res = new List<Detection>();
        foreach (var raw in Lines(log))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith("*****") || line.StartsWith("No malicious", StringComparison.OrdinalIgnoreCase)) continue;
            var parts = Regex.Split(line, @"\s{2,}");
            if (parts.Length < 2 || !parts[0].Contains('.')) continue;
            res.Add(new("AdwCleaner", parts[^1], parts[0], true));
        }
        return WithSummaryFallback("AdwCleaner", res, AdwDetected.Match(log));
    }

    static readonly Regex HmpThreats = new(@"^\s*Threats[\s.]*:\s*([\d,.]+)", RegexOptions.Multiline | RegexOptions.CultureInvariant);
    static readonly Regex HmpObject = new(@"^\s+([A-Za-z]:\\.+?|HKLM\\.+?|HKU\\.+?|HKCU\\.+?)\s*(\(.*\))?$", RegexOptions.CultureInvariant);
    static readonly Regex HmpVendor = new(@"^\s+(\S[^.:]*?)\s*[\s.]+:\s*(.+)$", RegexOptions.CultureInvariant);
    static readonly HashSet<string> HmpFacts = new(StringComparer.OrdinalIgnoreCase)
        { "Size", "Age", "Entropy", "Product", "Publisher", "Description", "Version", "Copyright", "LanguageID", "RSA Key Size", "Authenticode", "Fuzzy", "Startup", "Process", "Program", "Uninstaller", "Created", "Modified", "Accessed", "Path", "Signer" };

    /// <summary>HitmanPro text log: object path lines, then "Vendor . . . : Detection" lines under it.</summary>
    public static IReadOnlyList<Detection> HitmanPro(string log)
    {
        var res = new List<Detection>();
        string? current = null;
        bool inThreatSection = false;
        foreach (var line in Lines(log))
        {
            if (line.TrimEnd().EndsWith("____"))
            {
                var title = line.Trim().TrimEnd('_').Trim();
                inThreatSection = !title.StartsWith("Cookies", StringComparison.OrdinalIgnoreCase);
                current = null;
                continue;
            }
            if (!inThreatSection) continue;
            var o = HmpObject.Match(line);
            if (o.Success && !line.Contains(" : ")) { current = o.Groups[1].Value.Trim(); continue; }
            var v = HmpVendor.Match(line);
            if (current != null && v.Success && !HmpFacts.Contains(v.Groups[1].Value.Trim()))
            {
                res.Add(new("HitmanPro", current, $"{v.Groups[2].Value.Trim()} ({v.Groups[1].Value.Trim()})", true));
                current = null; // one detection per object is enough
            }
        }
        return WithSummaryFallback("HitmanPro", res, HmpThreats.Match(log));
    }

    static IReadOnlyList<Detection> WithSummaryFallback(string engine, List<Detection> parsed, Match count)
    {
        if (parsed.Count == 0 && count.Success && int.TryParse(count.Groups[1].Value, out var n) && n > 0)
            parsed.Add(new(engine, engine, $"{n} tespit (ayrıntı için {engine} loguna bak)", true));
        return parsed;
    }
}
