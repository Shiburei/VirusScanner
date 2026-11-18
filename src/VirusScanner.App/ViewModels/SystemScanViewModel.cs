using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VirusScanner.Core;
using VirusScanner.Core.Analysis;
using VirusScanner.Core.Engines;
using VirusScanner.Core.Persistence;
using VirusScanner.Core.Remediation;
using VirusScanner.Core.Scanning;

namespace VirusScanner.App.ViewModels;

#pragma warning disable MVVMTK0045
public sealed partial class Selectable<T>(T item) : ObservableObject
{
    public T Item { get; } = item;
    [ObservableProperty] bool _isSelected;
    [ObservableProperty] string? _note;
}

public sealed partial class EngineChoice(string name, bool available, string hint) : ObservableObject
{
    public string Name { get; } = name;
    public bool Available { get; } = available;
    public string Hint { get; } = hint;
    // KVRT waits for the user in its own window, so it is opt-in per scan.
    [ObservableProperty] bool _isChecked = available && name != "KVRT";
}

public sealed partial class SystemScanViewModel : ObservableObject
{
    [ObservableProperty] bool _quick = true;
    [ObservableProperty] bool _full;
    [ObservableProperty] bool _custom;
    [ObservableProperty] string _customPath = "";
    [ObservableProperty] bool _isRunning;
    [ObservableProperty] bool _isPaused;
    [ObservableProperty] string _phase = "Hazır";
    [ObservableProperty] string _counter = "";
    [ObservableProperty] string? _current;
    [ObservableProperty] string _status = "";
    [ObservableProperty] ScanReport? _report;
    [ObservableProperty] string? _reportJsonPath;

    public ObservableCollection<EngineChoice> Engines { get; } = [];
    public ObservableCollection<Selectable<TargetResult>> Results { get; } = [];
    public ObservableCollection<Selectable<PersistenceEntry>> Persistence { get; } = [];
    public ObservableCollection<EngineRun> EngineRuns { get; } = [];
    public ObservableCollection<string> Unreadable { get; } = [];

    PauseGate? _pause;
    CancellationTokenSource? _cts;

    public SystemScanViewModel() => RefreshEngines();

    public void RefreshEngines()
    {
        var p = Services.Paths;
        Engines.Clear();
        Engines.Add(new("ClamAV", EngineLocator.ClamAvDir() != null, "Her zaman önerilir"));
        Engines.Add(new("YARA", EngineLocator.YaraExe() != null && File.Exists(EngineFactory.CompiledRulesPath(p)), "Kurallar Güncelle ile indirilir"));
        foreach (var s in ExternalScanners.All)
            Engines.Add(new(s.Name, s.IsAvailable(p), s.Name == "KVRT" ? "Kendi penceresinde çalışır, işlemleri sen onaylarsın" : "Sadece tespit modunda çalışır"));
    }

    [RelayCommand]
    void BrowseFolder()
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog { Title = "Taranacak klasörü seç" };
        if (dlg.ShowDialog() == true) { CustomPath = dlg.FolderName; Custom = true; }
    }

    public async Task StartCustomAsync(string path)
    {
        CustomPath = path;
        Custom = true;
        await StartAsync();
    }

    [RelayCommand]
    async Task StartAsync()
    {
        if (IsRunning) return;
        if (Custom && !Directory.Exists(CustomPath) && !File.Exists(CustomPath)) { Status = "Önce taranacak klasörü seç."; return; }
        var kind = Full ? ScanKind.Full : Custom ? ScanKind.Custom : ScanKind.Quick;
        var chosen = Engines.Where(e => e.Available && e.IsChecked).Select(e => e.Name).ToHashSet();
        if (chosen.Count == 0) { Status = "En az bir motor seç."; return; }

        IsRunning = true; IsPaused = false; Status = "";
        Results.Clear(); Persistence.Clear(); EngineRuns.Clear(); Unreadable.Clear(); Report = null;
        _pause = new PauseGate();
        _cts = new CancellationTokenSource();
        var p = Services.Paths;
        var scanner = new SystemScanner(p, new Exclusions(p),
            (req, ct) => EngineFactory.StartFileEnginesAsync(p, ct, req.Engines.Contains("ClamAV"), req.Engines.Contains("YARA")),
            ExternalScanners.All, Services.Vt(),
            () => new PersistenceCollector().Collect(), ProcessCollector.ImagesAndModules, PersistenceCollector.BrowserExtensionDirs);
        var progress = new Progress<ScanProgress>(sp =>
        {
            Phase = sp.Phase;
            Counter = $"{sp.Done:N0} / {sp.Queued:N0} dosya · {sp.Threats} tehdit";
            if (sp.Current != null) Current = sp.Current;
        });
        try
        {
            var report = await Task.Run(() => scanner.RunAsync(new ScanRequest(kind, Custom ? CustomPath : null, chosen), progress, _pause, _cts.Token));
            Show(report);
            ReportJsonPath = Services.Reports.Save(report);
            Status = report.Cancelled ? "Tarama iptal edildi; o ana kadarki sonuçlar gösteriliyor." : $"Bitti: {report.Results.Count} bulgu.";
        }
        finally
        {
            IsRunning = false; IsPaused = false; Current = null;
        }
    }

    void Show(ScanReport r)
    {
        Report = r;
        foreach (var t in r.Results) Results.Add(new(t));
        foreach (var e in r.Persistence.OrderBy(e => e.Signature?.Status == SignatureStatus.Valid).ThenBy(e => e.Kind)) Persistence.Add(new(e));
        foreach (var e in r.EngineRuns) EngineRuns.Add(e);
        foreach (var u in r.Unreadable) Unreadable.Add(u);
    }

    [RelayCommand]
    void PauseResume()
    {
        if (_pause is null) return;
        if (_pause.IsPaused) { _pause.Resume(); IsPaused = false; }
        else { _pause.Pause(); IsPaused = true; }
    }

    [RelayCommand]
    void Cancel()
    {
        _pause?.Resume();
        _cts?.Cancel();
    }

    [RelayCommand]
    void OpenReport()
    {
        if (ReportJsonPath != null) Services.OpenUnelevated(Path.ChangeExtension(ReportJsonPath, ".html"));
    }

    List<Selectable<TargetResult>> SelectedFiles() =>
        Results.Where(r => r.IsSelected && File.Exists(r.Item.Path)).ToList();

    static bool Confirm(string title, string text, IEnumerable<string> items) =>
        MessageBox.Show(text + "\n\n" + string.Join("\n", items.Take(15)) + (items.Count() > 15 ? $"\n… ve {items.Count() - 15} tane daha" : ""),
            title, MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes;

    [RelayCommand]
    void QuarantineSelected() => QuarantineInternal(killFirst: false);

    [RelayCommand]
    void KillAndQuarantineSelected() => QuarantineInternal(killFirst: true);

    void QuarantineInternal(bool killFirst)
    {
        var sel = SelectedFiles();
        if (sel.Count == 0) { Status = "Karantina için diskte duran en az bir dosya seç."; return; }
        var text = killFirst
            ? "Bu dosyalardan çalışan süreçler sonlandırılacak (kritik Windows süreçleri hariç) ve dosyalar karantinaya alınacak. Karantinadan geri yüklenebilir."
            : "Bu dosyalar karantinaya alınacak. Karantinadan geri yüklenebilir.";
        if (!Confirm("Karantinaya al", text, sel.Select(s => s.Item.Path))) return;
        var q = new Quarantine(Services.Paths);
        foreach (var s in sel)
        {
            try
            {
                if (killFirst)
                    foreach (var pid in ProcessKiller.PidsForImage(s.Item.Path))
                        if (ProcessKiller.Kill(pid) == KillOutcome.RefusedCritical) s.Note = "Kritik süreç; sonlandırılmadı";
                var item = q.Add(s.Item.Path, s.Item.Detections.FirstOrDefault()?.ThreatName ?? FileAnalyzer.VerdictText(s.Item.Verdict));
                s.Note = item.PendingDeleteOnReboot ? "Karantinada (orijinal yeniden başlatmada silinecek)" : "Karantinaya alındı";
                s.IsSelected = false;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { s.Note = "Hata: " + e.Message; }
        }
        Status = "Karantina işlemi bitti; ayrıntılar 'Durum' sütununda.";
    }

    [RelayCommand]
    void MarkFalsePositive()
    {
        var sel = Results.Where(r => r.IsSelected && r.Item.Sha256 != null).ToList();
        if (sel.Count == 0) return;
        if (!Confirm("Yanlış pozitif", "Bu dosyaların hash'leri hariç tutma listesine eklenecek; sonraki taramalarda atlanacaklar.", sel.Select(s => s.Item.Path))) return;
        var ex = new Exclusions(Services.Paths);
        foreach (var s in sel) { ex.MarkFalsePositive(s.Item); s.Note = "Yanlış pozitif olarak işaretlendi"; s.IsSelected = false; }
    }

    [RelayCommand]
    async Task AskVirusTotalAsync()
    {
        var vt = Services.Vt();
        if (vt is null) { Status = "VirusTotal için Ayarlar'dan API anahtarı gir."; return; }
        foreach (var s in Results.Where(r => r.IsSelected && r.Item.Sha256 != null).ToList())
        {
            s.Note = "VirusTotal'a soruluyor…";
            var r = await vt.LookupAsync(s.Item.Sha256!, CancellationToken.None);
            s.Note = r.Status switch
            {
                VtStatus.Found => $"VirusTotal: {r.Malicious}/{r.Total} zararlı",
                VtStatus.NotFound => "VirusTotal bu dosyayı tanımıyor",
                _ => r.Error,
            };
        }
    }

    [RelayCommand]
    void RemovePersistence()
    {
        var sel = Persistence.Where(r => r.IsSelected).ToList();
        if (sel.Count == 0) { Status = "Kaldırmak için başlangıç listesinden öğe seç."; return; }
        if (!Confirm("Başlangıç öğesini kaldır",
                "Seçilen öğeler devre dışı bırakılacak (servis/görev devre dışı, kayıt değeri yedeklenip silinir, Winlogon varsayılana döner). WMI dışındakiler geri alınabilir.",
                sel.Select(s => $"{s.Item.Kind}: {s.Item.Name} — {s.Item.Command}"))) return;
        var remover = new PersistenceRemover(Services.Paths);
        foreach (var s in sel)
        {
            try { s.Note = remover.Remove(s.Item).Action; s.IsSelected = false; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or KeyNotFoundException or System.Security.SecurityException or System.Management.ManagementException)
            { s.Note = "Hata: " + e.Message; }
        }
    }

    [RelayCommand]
    void LaunchEset() { if (!LaunchOnly.Eset(Services.Paths)) Status = "ESET Online Scanner engines klasöründe yok."; }

    [RelayCommand]
    void LaunchHousecall() { if (!LaunchOnly.Housecall(Services.Paths)) Status = "Housecall engines klasöründe yok."; }
}
#pragma warning restore MVVMTK0045
