using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Xml.Linq;

namespace VirusScanner.Core.Network;

public sealed record LanHost(string Ip, string? Mac, string? Vendor, string? Hostname, IReadOnlyList<int> OpenRiskyPorts);
public sealed record LocalSubnet(IPAddress Address, int Prefix, string Adapter, bool IsPublicProfile);

/// <summary>Device discovery + risky ports on the local subnet with nmap. No exploits, no brute force (spec S3d).</summary>
public static class LanScanner
{
    public static readonly IReadOnlyDictionary<int, string> RiskyPorts = new Dictionary<int, string>
    {
        [21] = "FTP", [23] = "Telnet", [135] = "RPC", [139] = "SMB (NetBIOS)", [445] = "SMB", [3389] = "RDP", [5900] = "VNC", [1900] = "UPnP",
    };

    public static IReadOnlyList<LocalSubnet> LocalSubnets()
    {
        var publicIdx = new HashSet<int>();
        try
        {
            using var s = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT InterfaceIndex, NetworkCategory FROM MSFT_NetConnectionProfile");
            foreach (ManagementObject o in s.Get())
                if (Convert.ToInt32(o["NetworkCategory"]) == 0) publicIdx.Add(Convert.ToInt32(o["InterfaceIndex"]));
        }
        catch (ManagementException) { }

        var res = new List<LocalSubnet>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback))
        {
            var props = nic.GetIPProperties();
            if (!props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork)) continue;
            int idx;
            try { idx = props.GetIPv4Properties().Index; } catch (NetworkInformationException) { continue; }
            foreach (var u in props.UnicastAddresses.Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork))
                res.Add(new(u.Address, u.PrefixLength, nic.Name, publicIdx.Contains(idx)));
        }
        return res;
    }

    /// <summary>shortcut: subnets larger than /24 are capped to our own /24 (a /16 sweep takes hours).</summary>
    public static string TargetCidr(IPAddress addr, int prefix)
    {
        var bits = Math.Max(prefix, 24);
        var b = addr.GetAddressBytes();
        uint v = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        var mask = uint.MaxValue << (32 - bits);
        var net = v & mask;
        return $"{net >> 24}.{(net >> 16) & 255}.{(net >> 8) & 255}.{net & 255}/{bits}";
    }

    public static async Task<IReadOnlyList<LanHost>> ScanAsync(string nmap, string cidr, CancellationToken ct)
    {
        var disc = await ProcessRunner.RunAsync(nmap, ["-sn", "-oX", "-", cidr], TimeSpan.FromMinutes(5), ct);
        var hosts = ParseXml(disc.StdOut, null);
        if (hosts.Count == 0) return hosts;
        var ports = string.Join(",", RiskyPorts.Keys.Where(k => k != 1900));
        var scan = await ProcessRunner.RunAsync(nmap,
            ["-Pn", "-sS", "-sU", "-p", $"T:{ports},U:1900", "--open", "-T4", "-oX", "-", .. hosts.Select(h => h.Ip)],
            TimeSpan.FromMinutes(15), ct);
        return ParseXml(disc.StdOut, scan.StdOut);
    }

    public static IReadOnlyList<LanHost> ParseXml(string discoveryXml, string? portsXml)
    {
        var open = new Dictionary<string, List<int>>();
        if (!string.IsNullOrWhiteSpace(portsXml))
            foreach (var h in SafeParse(portsXml).Descendants("host"))
            {
                var ip = h.Elements("address").FirstOrDefault(a => (string?)a.Attribute("addrtype") == "ipv4")?.Attribute("addr")?.Value;
                if (ip is null) continue;
                open[ip] = h.Descendants("port")
                    .Where(p => p.Element("state")?.Attribute("state")?.Value.StartsWith("open") == true)
                    .Select(p => int.Parse(p.Attribute("portid")!.Value))
                    .Where(RiskyPorts.ContainsKey).Distinct().ToList();
            }
        var res = new List<LanHost>();
        foreach (var h in SafeParse(discoveryXml).Descendants("host"))
        {
            if (h.Element("status")?.Attribute("state")?.Value != "up") continue;
            var addrs = h.Elements("address").ToList();
            var ip = addrs.FirstOrDefault(a => (string?)a.Attribute("addrtype") == "ipv4")?.Attribute("addr")?.Value;
            if (ip is null) continue;
            var mac = addrs.FirstOrDefault(a => (string?)a.Attribute("addrtype") == "mac");
            var name = h.Element("hostnames")?.Element("hostname")?.Attribute("name")?.Value;
            res.Add(new(ip, mac?.Attribute("addr")?.Value, mac?.Attribute("vendor")?.Value, name, open.GetValueOrDefault(ip) ?? []));
        }
        return res;
    }

    static XDocument SafeParse(string xml)
    {
        try { return XDocument.Parse(xml); } catch (System.Xml.XmlException) { return new XDocument(new XElement("nmaprun")); }
    }

    public static IReadOnlyList<NetworkFinding> Findings(IReadOnlyList<LanHost> hosts)
    {
        var res = new List<NetworkFinding>();
        foreach (var h in hosts)
        {
            res.Add(new("Yerel ağ", FindingSeverity.Info, $"Cihaz: {h.Ip}",
                string.Join(" · ", new[] { h.Hostname, h.Vendor, h.Mac }.Where(x => !string.IsNullOrEmpty(x)))));
            foreach (var port in h.OpenRiskyPorts)
                res.Add(new("Yerel ağ", FindingSeverity.Warning, $"{h.Ip}: {RiskyPorts[port]} açık ({port})",
                    "Bu servise ihtiyacın yoksa cihazda kapat; internete açık olmamalı"));
        }
        return res;
    }
}
