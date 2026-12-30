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
using VirusScanner.Core.Reports;
using VirusScanner.Core.Scanning;

namespace VirusScanner.App.ViewModels;

#pragma warning disable MVVMTK0045
public sealed partial class Selectable<T>(T item) : ObservableObject
{
    public T Item { get; } = item;
    [ObservableProperty] bool _isSelected;
    [ObservableProperty] bool _isExpanded; // all reasons shown, not only the first
    [ObservableProperty] string? _note;
}

/// <param name="Cause">Null shows every finding.</param>
public sealed record CauseFilter(string Name, int Count, string? Cause);

public sealed partial class EngineChoice(string name, bool available, string hint, bool isChecked) : ObservableObject
{
    public string Name { get; } = name;
    public bool Available { get; } = available;
    public string Hint { get; } = hint;
    [ObservableProperty] bool _isChecked = available && isChecked;
}

public sealed partial class SystemScanViewModel : ObservableObject
{
    [ObservableProperty] bool _flash;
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
    /// <summary>Button text while the report has files that ClamAV did not finish in time; null hides the button.</summary>
    [ObservableProperty] string? _rescanText;
    [ObservableProperty] string? _reportJsonPath;
    [ObservableProperty] double _percent;
    [ObservableProperty] string _percentText = "";
    [ObservableProperty] bool _isIndeterminate = true;
    /// <summary>Profile and engines take half the window, so they fold into <see cref="SettingsSummary"/> once there is something else to show.</summary>
    [ObservableProperty] bool _settingsOpen = true;
    [ObservableProperty] string _settingsSummary = "";

    ScanProgress? _last;
    DateTime _stepStart;
    (DateTime At, long Processed)? _rateStart;
    readonly System.Windows.Threading.DispatcherTimer _tick = new() { Interval = TimeSpan.FromSeconds(1) };

    public ObservableCollection<EngineChoice> Engines { get; } = [];
    public ObservableCollection<Selectable<TargetResult>> Results { get; } = [];
    /// <summary>Filters for the findings, one per cause; empty when all have the same cause.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasCauses))] IReadOnlyList<CauseFilter> _causes = [];
    [ObservableProperty] CauseFilter? _cause;
    public bool HasCauses => Causes.Count > 0;
    /// <summary>Says how many findings of the report are not listed because they need nothing more; null when all are listed.</summary>
    [ObservableProperty] string? _handledNote;
    public ObservableCollection<Selectable<PersistenceEntry>> Persistence { get; } = [];
    public ObservableCollection<EngineRun> EngineRuns { get; } = [];
    public ObservableCollection<string> Unreadable { get; } = [];
    [ObservableProperty] string? _changesTitle;
    [ObservableProperty] IReadOnlyList<string> _changes = [];

    const string NotSaved = "Kaydedilmiş bir rapor yok.";
    PauseGate? _pause;
    CancellationTokenSource? _cts;

    public SystemScanViewModel()
    {
        RefreshEngines();
        ResultsView.Filter = r => Cause?.Cause is not { } c || Labels.Cause(((Selectable<TargetResult>)r).Item) == c;
        _tick.Tick += (_, _) => UpdateProgress(); // keeps elapsed time and ETA moving between reports
    }

    void UpdateProgress()
    {
        if (_last is not { } sp) return;
        Phase = (sp.Steps > 1 ? $"Adım {sp.Step}/{sp.Steps} · " : "") + sp.Phase;
        var threats = $"{sp.Threats} tehdit";
        if (sp.Step > 1) // MSRT, KVRT… report no progress of their own
        {
            IsIndeterminate = true; PercentText = "";
            Counter = $"geçen süre {Clock(DateTime.Now - _stepStart)} · {threats}";
        }
        else if (sp.CountDone && sp.Counted > 0)
        {
            var f = Math.Min(1.0, (double)sp.Processed / sp.Counted);
            IsIndeterminate = false; Percent = f * 100; PercentText = $"%{(int)Percent}";
            var eta = "";
            if (_rateStart is { } r && sp.Processed > r.Processed && f < 1 && DateTime.Now - r.At > TimeSpan.FromSeconds(5))
                eta = " · kalan " + Remaining((DateTime.Now - r.At) * ((double)(sp.Counted - sp.Processed) / (sp.Processed - r.Processed)));
            Counter = $"{sp.Processed:N0} / {sp.Counted:N0} dosya{eta} · {threats}";
        }
        else
        {
            IsIndeterminate = true; PercentText = "";
            Counter = sp.Counted > 0 ? $"dosyalar sayılıyor: {sp.Counted:N0} · {threats}" : threats;
        }
    }

    static string Clock(TimeSpan t) => t.TotalHours >= 1 ? t.ToString(@"h\:mm\:ss") : t.ToString(@"mm\:ss");

    static string Remaining(TimeSpan t) => t.TotalMinutes < 1 ? "1 dk'dan az"
        : t.TotalHours >= 1 ? $"~{(int)t.TotalHours} sa {t.Minutes} dk" : $"~{(int)Math.Ceiling(t.TotalMinutes)} dk";

    // The outside scanners take minutes and look at the whole PC whatever the profile, so a Flash or Custom scan leaves them out unless the user ticks them.
    partial void OnFlashChanged(bool value) => RefreshEngines();
    partial void OnCustomChanged(bool value) => RefreshEngines();

    /// <param name="keepTicks">Only looks again at which engines are installed; what the user ticked stays.</param>
    public void RefreshEngines(bool keepTicks = false)
    {
        var p = Services.Paths;
        var before = keepTicks ? Engines.Where(e => e.Available).ToDictionary(e => e.Name, e => e.IsChecked) : [];
        Engines.Clear();
        Engines.Add(new("ClamAV", EngineLocator.ClamAvDir() != null, "Her zaman önerilir", true));
        Engines.Add(new("YARA", EngineLocator.YaraExe() != null && File.Exists(EngineFactory.CompiledRulesPath(p)), "Kurallar Güncelle ile indirilir", true));
        foreach (var s in ExternalScanners.All)
            Engines.Add(new(s.Name, s.IsAvailable(p), s.Name == "KVRT" ? "Kendi penceresinde çalışır, işlemleri sen onaylarsın" : "Sadece tespit modunda çalışır",
                isChecked: !Flash && !Custom && s.Name != "KVRT")); // KVRT waits for the user in its own window, so it is opt-in per scan
        foreach (var e in Engines.Where(e => e.Available)) if (before.TryGetValue(e.Name, out var ticked)) e.IsChecked = ticked;
        Summarize();
    }

    void Summarize() => SettingsSummary = (Flash ? "Şimşek" : Full ? "Tam" : Custom ? $"Özel ({CustomPath})" : "Hızlı")
        + " · " + string.Join(", ", Engines.Where(e => e.Available && e.IsChecked).Select(e => e.Name));

    void CloseSettings() { Summarize(); SettingsOpen = false; }

    [RelayCommand]
    void ToggleSettings() { if (SettingsOpen) CloseSettings(); else SettingsOpen = true; }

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

    /// <summary>For the dashboard button; does nothing while a scan runs.</summary>
    public async Task StartProfileAsync(ScanKind kind)
    {
        if (IsRunning) return;
        Full = Custom = false; Flash = kind == ScanKind.Flash; Quick = !Flash;
        RefreshEngines();
        await StartAsync();
    }

    /// <summary>Shows the findings of a saved report, so they can be quarantined without scanning again.</summary>
    public void OpenSaved(string jsonPath)
    {
        if (IsRunning) return;
        var r = Services.Reports.Load(jsonPath);
        Clear();
        Show(r);
        CloseSettings();
        ReportJsonPath = jsonPath;
        Phase = "Kayıtlı tarama"; Counter = $"{ReportInfo.Text(r.Kind)} · {r.StartedAt.ToLocalTime():dd.MM.yyyy HH:mm}"; Status = ScanHistory.Unfinished(r) is { } w ? w + " Ayrıntı 'Motorlar' sekmesinde." : "";
    }

    void Clear()
    {
        Cause = null; Causes = []; HandledNote = null;
        Results.Clear(); Persistence.Clear(); EngineRuns.Clear(); Unreadable.Clear(); Report = null;
        ChangesTitle = null; Changes = [];
    }

    [RelayCommand]
    async Task StartAsync()
    {
        if (IsRunning) return;
        if (Custom && !Directory.Exists(CustomPath) && !File.Exists(CustomPath)) { Status = "Önce taranacak klasörü seç."; return; }
        var kind = Flash ? ScanKind.Flash : Full ? ScanKind.Full : Custom ? ScanKind.Custom : ScanKind.Quick;
        var chosen = Engines.Where(e => e.Available && e.IsChecked).Select(e => e.Name).ToHashSet();
        if (chosen.Count == 0) { Status = "En az bir motor seç."; return; }

        IsRunning = true; IsPaused = false; Status = "";
        CloseSettings();
        Clear();
        ReportJsonPath = null; // if this scan cannot be saved, nothing may open or replace the report of the last one
        _pause = new PauseGate();
        _cts = new CancellationTokenSource();
        var p = Services.Paths;
        var scanner = new SystemScanner(p, new Exclusions(p),
            (req, ct) => EngineFactory.StartFileEnginesAsync(p, ct, req.Engines.Contains("ClamAV"), req.Engines.Contains("YARA"),
                req.Kind is ScanKind.Quick or ScanKind.Flash ? TimeSpan.FromSeconds(30) : null),
            ExternalScanners.All, Services.Vt() is { } vt ? new VirusScanner.Core.VirusTotal.CachedVt(vt, p) : null,
            () => new PersistenceCollector().Collect(), ProcessCollector.ImagesAndModules, PersistenceCollector.BrowserExtensionDirs)
        {
            ConfirmVt = (files, time) => Application.Current.Dispatcher.InvokeAsync(() => MainWindow.Instance.AskVirusTotalAsync(files, Remaining(time), DateTime.Now + time)).Task.Unwrap(),
        };
        var progress = StartProgress();
        try
        {
            var report = await Task.Run(() => scanner.RunAsync(new ScanRequest(kind, Custom ? CustomPath : null, chosen), progress, _pause, _cts.Token));
            var changes = await Task.Run(() => ScanHistory.WhatChanged(Services.Reports.LoadAll(), report)); // before this report joins the others
            Show(report);
            ReportJsonPath = Services.Reports.Save(report);
            if (changes is { } c) { ChangesTitle = c.Title; Changes = c.Lines; }
            Status = report.Cancelled ? "Tarama iptal edildi; o ana kadarki sonuçlar gösteriliyor." : $"Bitti: {report.Results.Count} bulgu.";
            if (ScanHistory.Unfinished(report) is { } w) Status += $" {w} Ayrıntı 'Motorlar' sekmesinde.";
        }
        // Here and not in the callers: the dashboard and the context menu start a scan without waiting for it, so nobody would see the error.
        catch (Exception e) { Phase = "Tarama tamamlanamadı"; Status = "Tarama hatayla durdu: " + e.Message; }
        finally { EndProgress(); }
    }

    Progress<ScanProgress> StartProgress()
    {
        _last = null; _rateStart = null; _stepStart = DateTime.Now;
        Percent = 0; PercentText = ""; IsIndeterminate = true;
        _tick.Start();
        return new(sp =>
        {
            if (sp.Step != _last?.Step) _stepStart = DateTime.Now;
            if (sp.Phase != _last?.Phase) _rateStart = null; // archives take far longer per file than the rest
            // The rate is measured from the first scanned batch, so the slow preparation does not inflate the ETA.
            if (_rateStart is null && sp.Step == 1 && sp.Processed > 0) _rateStart = (DateTime.Now, sp.Processed);
            _last = sp;
            if (sp.Current != null) Current = sp.Current;
            UpdateProgress();
        });
    }

    void EndProgress()
    {
        _tick.Stop();
        IsRunning = false; IsPaused = false; Current = null; PercentText = "";
    }

    partial void OnReportChanged(ScanReport? value) =>
        RescanText = value is not null && Rescan.Files(value).Count is > 0 and var n ? $"Yarım kalanları tamamla ({n:N0})" : null;

    /// <summary>Optional, because it can take longer than the scan itself.</summary>
    [RelayCommand]
    async Task RescanAsync()
    {
        if (IsRunning || Report is not { } before) return;
        if (ReportJsonPath is not { } json) { Status = NotSaved; return; }
        IsRunning = true; IsPaused = false; Status = "";
        CloseSettings();
        _pause = new PauseGate();
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        var p = Services.Paths;
        var progress = StartProgress();
        try
        {
            var (now, error) = await Task.Run(() => Rescan.RunAsync(p, new Exclusions(p), before, c => EngineFactory.StartFileEnginesAsync(p, c, yara: false), progress, _pause, ct));
            Services.Reports.Update(json, now);
            // The findings stay usable meanwhile, so what the user did with them has to survive the refresh.
            var notes = Results.ToDictionary(r => r.Item.Path, r => r.Note, StringComparer.OrdinalIgnoreCase);
            var (title, changes) = (ChangesTitle, Changes);
            Clear();
            Show(now);
            foreach (var r in Results) r.Note = notes.GetValueOrDefault(r.Item.Path);
            ChangesTitle = title; Changes = changes;
            var left = Rescan.Files(now).Count;
            Status = (error != null ? $"Yarıda kaldı: {error}. " : ct.IsCancellationRequested ? "Durduruldu; o ana kadarki sonuçlar rapora eklendi. " : "Bitti: ")
                + $"{now.Stats.CleanCount - before.Stats.CleanCount:N0} dosya temiz çıktı, {now.Results.Count - before.Results.Count} yeni bulgu"
                + (left > 0 ? $", {left:N0} dosya hâlâ bekliyor." : now.Unreadable.Count > 0 ? ". Taranamayanların listesi 'Taranamayanlar' sekmesinde." : ".");
        }
        finally { EndProgress(); }
    }

    void Show(ScanReport r)
    {
        Report = r;
        var handled = HandledFindings.Check(Services.Paths);
        foreach (var t in r.Results.Where(t => !handled(t))) Results.Add(new(t));
        RefreshFindings();
        foreach (var e in r.Persistence.OrderBy(e => e.Signature?.Status == SignatureStatus.Valid).ThenBy(e => e.Kind)) Persistence.Add(new(e));
        foreach (var e in r.EngineRuns) EngineRuns.Add(e);
        foreach (var u in r.Unreadable) Unreadable.Add(u);
    }

    /// <summary>Counts and filters again after findings have left the list; the chosen filter stays while it still has findings.</summary>
    void RefreshFindings()
    {
        var chosen = Cause?.Cause;
        var causes = Results.GroupBy(r => Labels.Cause(r.Item)).Select(g => new CauseFilter(g.Key, g.Count(), g.Key)).ToList();
        Causes = causes.Count > 1 ? [new("Tümü", Results.Count, null), .. causes] : [];
        Cause = Causes.FirstOrDefault(c => c.Cause == chosen) ?? Causes.FirstOrDefault();
        var hidden = (Report?.Results.Count ?? 0) - Results.Count;
        HandledNote = hidden <= 0 ? null : (Results.Count == 0 ? "Bekleyen bulgu kalmadı. " : "") + $"{hidden:N0} bulgu listelenmiyor: işlem yapılmış ya da dosyası artık yok.";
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
        else Status = NotSaved;
    }

    partial void OnCauseChanged(CauseFilter? value) => ResultsView.Refresh();

    System.ComponentModel.ICollectionView ResultsView => System.Windows.Data.CollectionViewSource.GetDefaultView(Results);

    /// <summary>Ticks and buttons only reach the findings on screen, never one the filter hides.</summary>
    IEnumerable<Selectable<TargetResult>> Shown => ResultsView.Cast<Selectable<TargetResult>>();

    /// <summary>Ticks every finding shown; when all are ticked already, clears them.</summary>
    [RelayCommand]
    void ToggleSelection()
    {
        var rows = Shown.ToList();
        var on = rows.Any(r => !r.IsSelected);
        foreach (var r in rows) r.IsSelected = on;
    }

    List<Selectable<TargetResult>> SelectedFiles() =>
        Shown.Where(r => r.IsSelected && File.Exists(r.Item.Path)).ToList();

    static Task<bool> Confirm(string title, string text, IEnumerable<string> items, string yes) =>
        MainWindow.Instance.AskAsync(title, text + "\n\n" + string.Join("\n", items.Take(15)) + (items.Count() > 15 ? $"\n… ve {items.Count() - 15} tane daha" : ""), yes);

    [RelayCommand]
    Task QuarantineSelected() => QuarantineInternal(killFirst: false);

    [RelayCommand]
    Task KillAndQuarantineSelected() => QuarantineInternal(killFirst: true);

    async Task QuarantineInternal(bool killFirst)
    {
        var sel = SelectedFiles();
        if (sel.Count == 0) { Status = "Karantina için diskte duran en az bir dosya seç."; return; }
        var text = killFirst
            ? "Bu dosyalardan çalışan süreçler sonlandırılacak (kritik Windows süreçleri hariç) ve dosyalar karantinaya alınacak. Karantinadan geri yüklenebilir."
            : "Bu dosyalar karantinaya alınacak. Karantinadan geri yüklenebilir.";
        if (!await Confirm(killFirst ? "Sonlandırılıp karantinaya alınsın mı?" : "Karantinaya alınsın mı?", text, sel.Select(s => s.Item.Path), killFirst ? "Sonlandır ve al" : "Karantinaya al")) return;
        var q = new Quarantine(Services.Paths);
        int done = 0, pending = 0, critical = 0;
        foreach (var s in sel)
        {
            try
            {
                if (killFirst)
                    foreach (var pid in ProcessKiller.PidsForImage(s.Item.Path))
                        if (ProcessKiller.Kill(pid) == KillOutcome.RefusedCritical) critical++;
                var item = q.Add(s.Item.Path, s.Item.Detections.FirstOrDefault()?.ThreatName ?? FileAnalyzer.VerdictText(s.Item.Verdict));
                done++;
                if (item.PendingDeleteOnReboot) pending++;
                Results.Remove(s);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or OutOfMemoryException) { s.Note = "Hata: " + e.Message; }
        }
        RefreshFindings();
        Status = $"{done} dosya karantinaya alındı."
            + (pending > 0 ? $" {pending} tanesinin orijinali yeniden başlatınca silinecek." : "")
            + (critical > 0 ? $" {critical} kritik Windows süreci sonlandırılmadı." : "")
            + (done < sel.Count ? $" {sel.Count - done} dosya alınamadı; nedeni 'Durum' sütununda." : "");
    }

    [RelayCommand]
    async Task MarkFalsePositive()
    {
        var sel = Shown.Where(r => r.IsSelected && r.Item.Sha256 != null).ToList();
        if (sel.Count == 0) { Status = "Yanlış pozitif olarak işaretlemek için hash'i bilinen en az bir dosya seç."; return; }
        if (!await Confirm("Yanlış pozitif olarak işaretlensin mi?", "Bu dosyaların hash'leri hariç tutma listesine eklenecek; sonraki taramalarda atlanacaklar.", sel.Select(s => s.Item.Path), "İşaretle")) return;
        var ex = new Exclusions(Services.Paths);
        foreach (var s in sel) ex.MarkFalsePositive(s.Item);
        // The mark is for the content, so copies of the same file are done too.
        foreach (var r in Results.Where(r => r.Item.Sha256 is { } h && ex.IsExcludedHash(h)).ToList()) Results.Remove(r);
        RefreshFindings();
        Status = $"{sel.Count} dosya yanlış pozitif olarak işaretlendi.";
    }

    [RelayCommand]
    async Task AskVirusTotalAsync()
    {
        var vt = Services.Vt();
        if (vt is null) { Status = "VirusTotal için Ayarlar'dan API anahtarı gir."; return; }
        foreach (var s in Shown.Where(r => r.IsSelected && r.Item.Sha256 != null).ToList())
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
    async Task RemovePersistence()
    {
        var sel = Persistence.Where(r => r.IsSelected).ToList();
        if (sel.Count == 0) { Status = "Kaldırmak için başlangıç listesinden öğe seç."; return; }
        if (!await Confirm("Başlangıçtan kaldırılsın mı?",
                "Seçilen öğeler devre dışı bırakılacak (servis/görev devre dışı, kayıt değeri yedeklenip silinir, Winlogon varsayılana döner). WMI dışındakiler geri alınabilir.",
                sel.Select(s => $"{Labels.Text(s.Item.Kind)}: {s.Item.DisplayName} — {s.Item.Command}"), "Kaldır")) return;
        var remover = new PersistenceRemover(Services.Paths);
        foreach (var s in sel)
        {
            try { s.Note = remover.Remove(s.Item).Action; s.IsSelected = false; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or KeyNotFoundException or System.Security.SecurityException or System.Management.ManagementException)
            { s.Note = "Hata: " + e.Message; }
        }
    }

    [RelayCommand]
    void LaunchEset() { if (LaunchOnly.Eset(Services.Paths) is { } why) Status = "ESET Online Scanner: " + why; }

    [RelayCommand]
    void LaunchHousecall() { if (LaunchOnly.Housecall(Services.Paths) is { } why) Status = "Housecall: " + why; }
}
#pragma warning restore MVVMTK0045
