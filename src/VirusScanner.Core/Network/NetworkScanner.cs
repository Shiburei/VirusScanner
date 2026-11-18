using System.Net;
using VirusScanner.Core.Engines;
using VirusScanner.Core.Scanning;

namespace VirusScanner.Core.Network;

public sealed record ConnectionRow(TcpConnection Connection, string? Match);

public sealed class NetworkScanner(AppPaths p)
{
    public IReadOnlyList<ConnectionRow> LastConnections { get; private set; } = [];

    public async Task<ScanReport> RunAsync(bool includeLan, IProgress<ScanProgress> progress, CancellationToken ct)
    {
        var started = DateTimeOffset.Now;
        var findings = new List<NetworkFinding>();
        var results = new List<TargetResult>();
        void Report(string phase) => progress.Report(new(0, 0, null, findings.Count(f => f.Severity == FindingSeverity.Danger), phase));

        Report("Aktif bağlantılar kontrol ediliyor");
        var intel = ThreatIntel.Load(p);
        if (intel.Count == 0) findings.Add(new("Bağlantılar", FindingSeverity.Warning, "IP listeleri henüz indirilmedi", "Pano'dan Güncelle'ye bas"));
        var conns = await Task.Run(ConnectionTable.Get, ct);
        var rows = conns
            .Where(c => c.State != "LISTEN" && !IPAddress.IsLoopback(c.Remote.Address) && !c.Remote.Address.Equals(IPAddress.Any) && !c.Remote.Address.Equals(IPAddress.IPv6Any))
            .Select(c => new ConnectionRow(c, intel.Match(c.Remote.Address))).ToList();
        LastConnections = rows;
        foreach (var r in rows.Where(r => r.Match != null))
        {
            var proc = r.Connection.ProcessPath ?? $"PID {r.Connection.Pid}";
            findings.Add(new("Bağlantılar", FindingSeverity.Danger, "Bilinen kötü amaçlı IP'ye bağlantı", $"{proc} → {r.Connection.Remote} ({r.Match})"));
            if (r.Connection.ProcessPath != null && results.All(x => x.Path != r.Connection.ProcessPath))
                results.Add(new(r.Connection.ProcessPath, null, Verdict.Suspicious, [$"Bilinen kötü amaçlı IP'ye bağlı: {r.Connection.Remote.Address} ({r.Match})"], [], [], null));
        }
        findings.Add(new("Bağlantılar", FindingSeverity.Info, $"{rows.Count} dış bağlantı kontrol edildi", $"{intel.Count} kayıtlık IP listesiyle karşılaştırıldı"));

        Report("Ağ ayarları kontrol ediliyor");
        findings.AddRange(HijackChecks.Hosts(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts")));
        findings.AddRange(HijackChecks.Dns());
        findings.AddRange(HijackChecks.Proxy());
        findings.AddRange(HijackChecks.RootCerts(p));

        Report("Wi-Fi kontrol ediliyor");
        var wifi = WifiSecurity.Current();
        if (wifi != null)
            findings.Add(WifiSecurity.Assess(wifi) ?? new("Wi-Fi", FindingSeverity.Info, $"Wi-Fi: {wifi.Ssid}", $"{wifi.Auth} / {wifi.Cipher} — güvenli"));

        bool cancelled = false;
        if (includeLan)
        {
            var nmap = EngineLocator.Nmap();
            if (nmap is null) findings.Add(new("Yerel ağ", FindingSeverity.Warning, "nmap bulunamadı", "Yerel ağ taraması atlandı"));
            else
                foreach (var sn in LanScanner.LocalSubnets().DistinctBy(s => LanScanner.TargetCidr(s.Address, s.Prefix)))
                {
                    var cidr = LanScanner.TargetCidr(sn.Address, sn.Prefix);
                    Report($"Yerel ağ taranıyor: {cidr} (birkaç dakika sürebilir)");
                    try { findings.AddRange(LanScanner.Findings(await LanScanner.ScanAsync(nmap, cidr, ct))); }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { cancelled = true; break; }
                }
        }

        Report(cancelled ? "İptal edildi" : "Bitti");
        return new ScanReport(Guid.NewGuid(), ScanKind.Network, started, DateTimeOffset.Now, results, [], [], findings, [],
            new ScanStats(0, 0, 0), Cancelled: cancelled);
    }
}
