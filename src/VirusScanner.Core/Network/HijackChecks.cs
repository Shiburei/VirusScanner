using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;

namespace VirusScanner.Core.Network;

/// <summary>Signs that network settings were tampered with: hosts, DNS, proxy, root certificates (spec S3b).</summary>
public static class HijackChecks
{
    // Security vendors and update endpoints: malware blocks or redirects these to stay hidden.
    static readonly string[] SecurityDomains =
        ["virustotal.com", "kaspersky", "eset", "malwarebytes", "trendmicro", "sophos", "clamav.net", "abuse.ch", "bitdefender", "avast", "avg.com",
         "windowsupdate.com", "update.microsoft.com", "wdcp.microsoft.com", "wd.microsoft.com", "go.microsoft.com"];
    // Redirecting (not blocking) any of these to another IP is a classic hijack.
    static readonly string[] RedirectSensitive = [.. SecurityDomains, "microsoft.com", "windows.com", "google.com", "bing.com", "github.com"];

    static bool IsBlockTarget(string ip) => ip is "0.0.0.0" or "::" or "::1" || ip.StartsWith("127.");

    /// <summary>
    /// Blocking (0.0.0.0/127.x) telemetry or ads is common privacy hardening → one Info line.
    /// Blocking security/update sites → Warning. Redirecting sensitive domains to a real IP → Danger.
    /// </summary>
    public static IReadOnlyList<NetworkFinding> Hosts(string hostsPath)
    {
        var res = new List<NetworkFinding>();
        if (!File.Exists(hostsPath)) return res;
        var blocked = new List<string>();
        foreach (var raw in File.ReadLines(hostsPath))
        {
            var line = raw.Split('#')[0].Trim();
            if (line.Length == 0) continue;
            var parts = line.Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            var ip = parts[0];
            foreach (var host in parts[1..])
            {
                if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) continue;
                bool Has(string[] list) => list.Any(d => host.Contains(d, StringComparison.OrdinalIgnoreCase));
                if (IsBlockTarget(ip))
                {
                    if (Has(SecurityDomains)) res.Add(new("hosts", FindingSeverity.Warning, "Güvenlik/güncelleme sitesi engellenmiş", $"{ip} {host} (bunu sen yapmadıysan zararlı yazılım işareti)"));
                    else blocked.Add(host);
                }
                else if (Has(RedirectSensitive)) res.Add(new("hosts", FindingSeverity.Danger, "Güvenlik/güncelleme sitesi başka IP'ye yönlendirilmiş", $"{ip} {host}"));
                else res.Add(new("hosts", FindingSeverity.Info, "hosts dosyasında özel girdi", $"{ip} {host}"));
            }
        }
        if (blocked.Count > 0)
            res.Add(new("hosts", FindingSeverity.Info, $"hosts dosyasında {blocked.Count} alan adı engellenmiş",
                "Gizlilik/telemetri veya reklam engelleme olabilir: " + string.Join(", ", blocked.Take(5)) + (blocked.Count > 5 ? ", …" : "")));
        return res;
    }

    static readonly HashSet<string> KnownResolvers =
    [
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
        "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9",
    ];

    public static NetworkFinding? DnsFinding(IPAddress ip, string adapter)
    {
        if (IsPrivate(ip) || KnownResolvers.Contains(ip.ToString())) return null;
        return new("DNS", FindingSeverity.Warning, "Bilinmeyen DNS sunucusu", $"{adapter}: {ip} (ISS'nin DNS'i olabilir; tanımıyorsan kontrol et)");
    }

    public static bool IsPrivate(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal) return true;
            var b0 = ip.GetAddressBytes()[0];
            return (b0 & 0xFE) == 0xFC; // fc00::/7 unique local
        }
        var b = ip.GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || (b[0] == 169 && b[1] == 254);
    }

    public static IReadOnlyList<NetworkFinding> Dns()
    {
        var res = new List<NetworkFinding>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback))
            foreach (var dns in nic.GetIPProperties().DnsAddresses)
                if (DnsFinding(dns, nic.Name) is { } f) res.Add(f);
        return res;
    }

    public static IReadOnlyList<NetworkFinding> Proxy()
    {
        var res = new List<NetworkFinding>();
        using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
        {
            if (k?.GetValue("ProxyEnable") is int en && en == 1)
                res.Add(new("Proxy", FindingSeverity.Warning, "Sistem proxy'si açık", k.GetValue("ProxyServer") as string ?? "?"));
            if (k?.GetValue("AutoConfigURL") is string pac && pac.Length > 0)
                res.Add(new("Proxy", FindingSeverity.Warning, "Otomatik proxy betiği (PAC) ayarlı", pac));
        }
        if (WinHttpGetDefaultProxyConfiguration(out var info))
        {
            try
            {
                if (info.dwAccessType == 3 && info.lpszProxy != IntPtr.Zero)
                    res.Add(new("Proxy", FindingSeverity.Warning, "WinHTTP proxy ayarlı", Marshal.PtrToStringUni(info.lpszProxy) ?? "?"));
            }
            finally
            {
                if (info.lpszProxy != IntPtr.Zero) GlobalFree(info.lpszProxy);
                if (info.lpszProxyBypass != IntPtr.Zero) GlobalFree(info.lpszProxyBypass);
            }
        }
        return res;
    }

    /// <summary>
    /// Root CA store vs a baseline taken on first run. New roots are reported once (Warning: Windows also adds
    /// Microsoft-program roots on demand) and then folded into the baseline.
    /// </summary>
    public static IReadOnlyList<NetworkFinding> RootCerts(AppPaths p)
    {
        var file = Path.Combine(p.Data, "rootcerts-baseline.json");
        var current = new Dictionary<string, string>();
        foreach (var loc in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            using var store = new X509Store(StoreName.Root, loc);
            store.Open(OpenFlags.ReadOnly);
            foreach (var c in store.Certificates) current.TryAdd(c.Thumbprint, c.Subject);
        }
        var baseline = JsonStore.Load<List<string>?>(file, () => null);
        JsonStore.Save(file, current.Keys.Union(baseline ?? []).ToList());
        if (baseline is null)
            return [new("Sertifika", FindingSeverity.Info, "Kök sertifikalar için temel kayıt alındı", $"{current.Count} kök sertifika kaydedildi; sonraki taramalarda yeni eklenenler gösterilecek")];
        var known = baseline.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return current.Where(kv => !known.Contains(kv.Key))
            .Select(kv => new NetworkFinding("Sertifika", FindingSeverity.Warning, "Yeni kök sertifika eklendi", $"{kv.Value} ({kv.Key})")).ToList();
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WINHTTP_PROXY_INFO { public uint dwAccessType; public IntPtr lpszProxy; public IntPtr lpszProxyBypass; }

    [DllImport("winhttp.dll", SetLastError = true)]
    static extern bool WinHttpGetDefaultProxyConfiguration(out WINHTTP_PROXY_INFO info);

    [DllImport("kernel32.dll")]
    static extern IntPtr GlobalFree(IntPtr h);
}
