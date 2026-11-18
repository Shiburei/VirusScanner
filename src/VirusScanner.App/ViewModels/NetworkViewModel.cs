using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VirusScanner.Core;
using VirusScanner.Core.Network;
using VirusScanner.Core.Scanning;

namespace VirusScanner.App.ViewModels;

#pragma warning disable MVVMTK0045
public sealed record FindingRow(string Severity, string Category, string Title, string Detail, FindingSeverity Level);

public sealed partial class NetworkViewModel : ObservableObject
{
    [ObservableProperty] bool _includeLan = true;
    [ObservableProperty] bool _nmapMissing;
    [ObservableProperty] bool _isRunning;
    [ObservableProperty] string _phase = "Hazır";
    [ObservableProperty] string _status = "";
    [ObservableProperty] string? _reportJsonPath;

    public ObservableCollection<FindingRow> Findings { get; } = [];
    public ObservableCollection<Selectable<ConnectionRow>> Connections { get; } = [];

    /// <summary>Called on every visit, so installing nmap takes effect without restarting the app.</summary>
    public void CheckNmap()
    {
        var missing = VirusScanner.Core.Engines.EngineLocator.Nmap() is null;
        if (missing != NmapMissing) IncludeLan = !missing;
        NmapMissing = missing;
    }

    [RelayCommand]
    async Task RunAsync()
    {
        if (IsRunning) return;
        var lan = IncludeLan;
        if (lan)
        {
            var subnets = LanScanner.LocalSubnets();
            if (subnets.Any(s => s.IsPublicProfile) &&
                MessageBox.Show("Genel (public) bir ağdasın. Bu ağdaki cihazları taramak başkalarının cihazlarını taramak demek ve ağ yöneticisi tarafından saldırı olarak görülebilir. Yine de taransın mı?",
                    "Yerel ağ taraması", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
                lan = false;
        }
        IsRunning = true; Status = "";
        Findings.Clear(); Connections.Clear();
        try
        {
            var scanner = new NetworkScanner(Services.Paths);
            var progress = new Progress<ScanProgress>(p => Phase = p.Phase);
            var report = await Task.Run(() => scanner.RunAsync(lan, progress, CancellationToken.None));
            foreach (var f in report.Network.OrderByDescending(f => f.Severity))
                Findings.Add(new(f.Severity switch { FindingSeverity.Danger => "Tehlikeli", FindingSeverity.Warning => "Uyarı", _ => "Bilgi" }, f.Category, f.Title, f.Detail, f.Severity));
            foreach (var c in scanner.LastConnections.OrderByDescending(c => c.Match != null).ThenBy(c => c.Connection.ProcessPath))
                Connections.Add(new(c));
            ReportJsonPath = Services.Reports.Save(report);
            var danger = report.Network.Count(f => f.Severity == FindingSeverity.Danger);
            Status = danger == 0 ? "Tehlikeli bulgu yok." : $"{danger} tehlikeli bulgu var.";
        }
        finally { IsRunning = false; }
    }

    [RelayCommand]
    async Task AskVirusTotalAsync()
    {
        var vt = Services.Vt();
        if (vt is null) { Status = "VirusTotal için Ayarlar'dan API anahtarı gir."; return; }
        foreach (var c in Connections.Where(c => c.IsSelected).ToList())
        {
            c.Note = "VirusTotal'a soruluyor…";
            var r = await vt.LookupIpAsync(c.Item.Connection.Remote.Address.ToString(), CancellationToken.None);
            c.Note = r.Status == VtStatus.Found ? $"VirusTotal: {r.Malicious}/{r.Total} zararlı" : r.Status == VtStatus.NotFound ? "VirusTotal bilgisi yok" : r.Error;
        }
    }

    [RelayCommand]
    void OpenReport()
    {
        if (ReportJsonPath != null) Services.OpenUnelevated(Path.ChangeExtension(ReportJsonPath, ".html"));
    }
}
#pragma warning restore MVVMTK0045
