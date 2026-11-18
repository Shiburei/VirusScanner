using System.Net;
using VirusScanner.Core.Network;
using VirusScanner.Core.VirusTotal;

namespace VirusScanner.Core.Tests;

public class NetworkTests
{
    static string Fx(string n) => Path.Combine(AppContext.BaseDirectory, "Fixtures", n);

    [Fact]
    public void Intel_ParsesFeodoEtAndSpamhaus_Match()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        File.Copy(Fx("feodo.txt"), Path.Combine(p.Intel, ThreatIntel.FeodoFile));
        File.Copy(Fx("et-compromised.txt"), Path.Combine(p.Intel, ThreatIntel.EtFile));
        File.Copy(Fx("spamhaus-drop.json"), Path.Combine(p.Intel, ThreatIntel.SpamhausFile));
        var intel = ThreatIntel.Load(p);
        Assert.Equal("Feodo Tracker (abuse.ch)", intel.Match(IPAddress.Parse("178.62.3.223")));
        Assert.Equal("Emerging Threats", intel.Match(IPAddress.Parse("101.32.126.162")));
        Assert.Equal("Spamhaus DROP (SBL434604)", intel.Match(IPAddress.Parse("1.19.200.7")));
        Assert.Null(intel.Match(IPAddress.Parse("8.8.8.8")));
        Assert.Null(intel.Match(IPAddress.Parse("1.20.0.1")));
        Assert.Equal(6, intel.Count);
    }

    [Fact]
    public void Intel_NoFiles_Empty()
    {
        using var t = TestUtil.TempDir();
        Assert.Equal(0, ThreatIntel.Load(new AppPaths(t.Path)).Count);
    }

    [Fact]
    public void Hosts_FlagsSecurityDomainRedirect()
    {
        using var t = TestUtil.TempDir();
        File.WriteAllText(t.File("hosts"),
            "# yorum\n127.0.0.1 localhost\n6.6.6.6 www.virustotal.com\n0.0.0.0 www.kaspersky.com\n10.0.0.5 nas.local\n0.0.0.0 vortex.data.microsoft.com\n0.0.0.0 telemetry.microsoft.com\n");
        var f = HijackChecks.Hosts(t.File("hosts"));
        Assert.Contains(f, x => x.Severity == FindingSeverity.Danger && x.Detail.Contains("www.virustotal.com"));
        Assert.Contains(f, x => x.Severity == FindingSeverity.Warning && x.Detail.Contains("www.kaspersky.com"));
        Assert.Contains(f, x => x.Severity == FindingSeverity.Info && x.Detail.Contains("nas.local"));
        Assert.Contains(f, x => x.Severity == FindingSeverity.Info && x.Title.Contains("2 alan adı engellenmiş"));
        Assert.DoesNotContain(f, x => x.Detail.Contains("localhost"));
    }

    [Fact]
    public void Hosts_TelemetryBlocklist_IsInfoOnly()
    {
        using var t = TestUtil.TempDir();
        File.WriteAllText(t.File("hosts"), "0.0.0.0 settings-win.data.microsoft.com\n0.0.0.0 watson.telemetry.microsoft.com\n");
        Assert.All(HijackChecks.Hosts(t.File("hosts")), x => Assert.Equal(FindingSeverity.Info, x.Severity));
    }

    [Fact]
    public void Hosts_DefaultFile_NoDanger() =>
        Assert.DoesNotContain(HijackChecks.Hosts(@"C:\Windows\System32\drivers\etc\hosts"), x => x.Severity == FindingSeverity.Danger);

    [Theory]
    [InlineData("8.8.8.8", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("5.6.7.8", true)]
    public void Dns_UnknownPublicResolver_Warns(string ip, bool warn) =>
        Assert.Equal(warn, HijackChecks.DnsFinding(IPAddress.Parse(ip), "Ethernet") != null);

    [Theory]
    [InlineData("Open", FindingSeverity.Danger)]
    [InlineData("WEP", FindingSeverity.Danger)]
    [InlineData("WPA-PSK", FindingSeverity.Warning)]
    public void Wifi_Assess_Weak(string auth, FindingSeverity sev) =>
        Assert.Equal(sev, WifiSecurity.Assess(new WifiInfo("Ev", auth, "CCMP"))!.Severity);

    [Fact]
    public void Wifi_Assess_Wpa2Null() => Assert.Null(WifiSecurity.Assess(new WifiInfo("Ev", "WPA2-PSK", "CCMP")));

    [Fact]
    public void Wifi_Assess_TkipWarns() => Assert.Equal(FindingSeverity.Warning, WifiSecurity.Assess(new WifiInfo("Ev", "WPA2-PSK", "TKIP"))!.Severity);

    [Fact]
    public void Lan_ParseXml_HostsAndRiskyPorts()
    {
        var hosts = LanScanner.ParseXml(File.ReadAllText(Fx("nmap-sn.xml")), File.ReadAllText(Fx("nmap-ports.xml")));
        Assert.Equal(2, hosts.Count);
        var router = hosts.Single(h => h.Ip == "192.168.1.1");
        Assert.Equal("TP-Link", router.Vendor);
        Assert.Equal("router.lan", router.Hostname);
        Assert.Equal([1900], router.OpenRiskyPorts);
        var nas = hosts.Single(h => h.Ip == "192.168.1.20");
        Assert.Equal([445], nas.OpenRiskyPorts);
        var findings = LanScanner.Findings(hosts);
        Assert.Contains(findings, f => f.Title.Contains("SMB") && f.Title.Contains("192.168.1.20"));
        Assert.Contains(findings, f => f.Title.Contains("UPnP"));
    }

    [Fact]
    public void Lan_ScanTarget_CapsToSlash24() =>
        Assert.Equal("10.1.2.0/24", LanScanner.TargetCidr(IPAddress.Parse("10.1.2.77"), 16));

    [Fact]
    public void Connections_Live_NonEmpty()
    {
        var c = ConnectionTable.Get();
        Assert.NotEmpty(c);
        Assert.Contains(c, x => x.Pid > 0);
    }

    [Fact]
    public void RootCerts_FirstRunBaseline_ThenNoDiff()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        var first = HijackChecks.RootCerts(p);
        Assert.Contains(first, f => f.Title == "Kök sertifikalar için temel kayıt alındı");
        var second = HijackChecks.RootCerts(p);
        Assert.DoesNotContain(second, f => f.Severity == FindingSeverity.Danger);
    }

    [Fact]
    public async Task VtIp_Lookup_ParsesStats()
    {
        var h = new FakeHandler((req, _) =>
        {
            Assert.Equal("https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4", req.RequestUri!.ToString());
            return FakeHandler.Json("{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":3,\"suspicious\":0,\"harmless\":60,\"undetected\":30}}}}");
        });
        var r = await new VtClient(new HttpClient(h), "K").LookupIpAsync("1.2.3.4", CancellationToken.None);
        Assert.Equal(VtStatus.Found, r.Status);
        Assert.Equal(3, r.Malicious);
        Assert.Equal(93, r.Total);
        Assert.Equal("https://www.virustotal.com/gui/ip-address/1.2.3.4", r.Permalink);
    }
}
