using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace VirusScanner.Core.Network;

/// <summary>
/// Local IP blocklists (spec S13). abuse.ch retired most bulk exports in 2026, so Feodo Tracker is joined by
/// Emerging Threats "compromised IPs" and Spamhaus DROP (all free, keyless, matched offline).
/// </summary>
public sealed class ThreatIntel
{
    public const string FeodoFile = "feodo.txt", EtFile = "et-compromised.txt", SpamhausFile = "spamhaus-drop.json";
    public const string FeodoUrl = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";
    public const string EtUrl = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt";
    public const string SpamhausUrl = "https://www.spamhaus.org/drop/drop_v4.json";

    readonly Dictionary<string, string> _ips = new();
    readonly List<(uint Net, uint Mask, string Source)> _cidrs = [];

    public int Count => _ips.Count + _cidrs.Count;

    public static ThreatIntel Load(AppPaths p)
    {
        var t = new ThreatIntel();
        t.AddLines(Path.Combine(p.Intel, FeodoFile), "Feodo Tracker (abuse.ch)");
        t.AddLines(Path.Combine(p.Intel, EtFile), "Emerging Threats");
        var sh = Path.Combine(p.Intel, SpamhausFile);
        if (File.Exists(sh))
            foreach (var line in File.ReadLines(sh))
            {
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    if (!doc.RootElement.TryGetProperty("cidr", out var c)) continue;
                    var id = doc.RootElement.TryGetProperty("sblid", out var s) ? s.GetString() : null;
                    t.AddCidr(c.GetString()!, $"Spamhaus DROP ({id})");
                }
                catch (JsonException) { }
            }
        return t;
    }

    void AddLines(string file, string source)
    {
        if (!File.Exists(file)) return;
        foreach (var raw in File.ReadLines(file))
        {
            var l = raw.Trim();
            if (l.Length == 0 || l.StartsWith('#')) continue;
            if (l.Contains('/')) AddCidr(l, source);
            else if (IPAddress.TryParse(l, out var ip)) _ips.TryAdd(ip.ToString(), source);
        }
    }

    void AddCidr(string cidr, string source)
    {
        var parts = cidr.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || !int.TryParse(parts[1], out var bits)) return;
        var mask = bits == 0 ? 0u : uint.MaxValue << (32 - bits);
        _cidrs.Add((ToUInt(ip) & mask, mask, source));
    }

    static uint ToUInt(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    public string? Match(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (_ips.TryGetValue(ip.ToString(), out var s)) return s;
        if (ip.AddressFamily != AddressFamily.InterNetwork) return null;
        var v = ToUInt(ip);
        foreach (var (net, mask, src) in _cidrs) if ((v & mask) == net) return src;
        return null;
    }
}
