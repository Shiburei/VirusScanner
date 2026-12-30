using System.IO;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VirusScanner.Core;
using VirusScanner.Core.Analysis;
using VirusScanner.Core.Engines;
using VirusScanner.Core.Reports;

namespace VirusScanner.App.ViewModels;

public sealed record InfoRow(string Key, string Value);
public sealed record EngineRow(string Engine, string Result);

public sealed partial class FileAnalysisViewModel : ObservableObject
{
#pragma warning disable MVVMTK0045 // field-based [ObservableProperty]; not AOT-compiled
    [ObservableProperty] bool _isBusy;
    [ObservableProperty] string _status = "Bir dosyayı pencereye sürükle ya da seç.";
    [ObservableProperty] FileReport? _report;
    [ObservableProperty] string? _reportJsonPath;
#pragma warning restore MVVMTK0045

    static readonly WarmEngineSet EnginesInUse = new(ct => EngineFactory.StartFileEnginesAsync(Services.Paths, ct), () => EngineFactory.Stamp(Services.Paths), TimeSpan.FromMinutes(3));

    public IReadOnlyList<InfoRow> General => Report is null ? [] :
    [
        new("Dosya", Report.Facts.Path),
        new("Boyut", $"{Report.Facts.Size:N0} bayt"),
        new("Gerçek tür", Report.Facts.DetectedType + (Report.Facts.ExtensionMismatch ? $"  ⚠ {Report.Facts.MismatchReason}" : "")),
        new("MD5", Report.Facts.Md5),
        new("SHA1", Report.Facts.Sha1),
        new("SHA256", Report.Facts.Sha256),
    ];

    public string? SignatureText => Report?.Signature is { } s
        ? s.Status switch
        {
            SignatureStatus.Valid => $"Geçerli imza{(s.CatalogSigned ? " (Windows kataloğu)" : "")}: {s.Signer}",
            SignatureStatus.Unsigned => "İmzasız",
            SignatureStatus.Revoked => $"İmza sertifikası İPTAL EDİLMİŞ: {s.Signer}",
            _ => $"Geçersiz imza (dosya imzalandıktan sonra değiştirilmiş olabilir): {s.Signer}",
        }
        : null;

    public string? PeSummary => Report?.Pe is { } pe
        ? $"{(pe.Is64 ? "64-bit" : "32-bit")} {(pe.IsDll ? "DLL" : "EXE")}{(pe.IsDotNet ? " · .NET" : "")} · derlenme: {pe.CompiledAt?.ToLocalTime().ToString("dd.MM.yyyy HH:mm") ?? "?"} · imphash: {pe.ImpHash}"
        : null;

    public IReadOnlyList<PeSection> Sections => Report?.Pe?.Sections ?? [];
    public string? SuspiciousApis => Report?.Pe is { SuspiciousImports.Count: > 0 } pe ? "Şüpheli API'ler: " + string.Join(", ", pe.SuspiciousImports) : null;
    public IReadOnlyList<InfoRow> VersionInfo => Report?.Pe?.VersionInfo.Select(kv => new InfoRow(kv.Key, kv.Value)).ToList() ?? [];

    public IReadOnlyList<InfoRow> Strings => Report is null ? [] :
        Report.Facts.Urls.Select(u => new InfoRow("URL", u))
            .Concat(Report.Facts.Ips.Select(i => new InfoRow("IP", i)))
            .Concat(Report.Facts.RegistryPaths.Select(r => new InfoRow("Kayıt defteri", r))).ToList();

    public string? ContainerSummary => Report?.Container is { } c
        ? string.Join(" · ", new[]
        {
            c.Entries.Count > 0 ? $"{c.Entries.Count} giriş" : null,
            c.HasEncryptedEntries ? "şifreli girişler var" : null,
            c.HasMacros ? "MAKRO İÇERİYOR" : null,
            c.PdfJavaScript + c.PdfAutoAction + c.PdfLaunch + c.PdfEmbeddedFiles > 0
                ? $"PDF: JavaScript {c.PdfJavaScript}, otomatik eylem {c.PdfAutoAction}, Launch {c.PdfLaunch}, gömülü dosya {c.PdfEmbeddedFiles}" : null,
        }.Where(x => x != null)) is { Length: > 0 } s ? s : "Etkin içerik yok"
        : null;

    public IReadOnlyList<ArchiveEntry> Entries => Report?.Container?.Entries ?? [];
    public IReadOnlyList<TargetResult> InnerFiles => Report?.InnerFiles ?? [];

    public IReadOnlyList<EngineRow> Engines => Report?.Engines.Select(e => new EngineRow(e.Engine,
        e.Status switch
        {
            EngineStatus.Ok => e.Detections.Count == 0 ? e.Error ?? "temiz" : string.Join(", ", e.Detections.Select(d => d.ThreatName)),
            _ => e.Error ?? Labels.Text(e.Status),
        })).ToList() ?? [];

    public string? VtSummary => Report?.Vt is { } vt
        ? vt.Status switch
        {
            VtStatus.Found => $"{vt.Malicious}/{vt.Total} motor zararlı dedi" + (vt.Suspicious > 0 ? $", {vt.Suspicious} şüpheli" : ""),
            VtStatus.NotFound => "VirusTotal bu dosyayı tanımıyor. İstersen yükleyebilirsin.",
            VtStatus.Disabled => "VirusTotal kapalı (Ayarlar'dan API anahtarı gir).",
            _ => vt.Error ?? "VirusTotal kullanılamadı",
        }
        : null;

    public IReadOnlyList<VtEngineResult> VtEngines => Report?.Vt?.Engines
        .OrderBy(e => e.Category is "malicious" or "suspicious" ? 0 : 1).ThenBy(e => e.Engine).ToList() ?? [];

    public bool CanUploadVt => Report?.Vt?.Status == VtStatus.NotFound && !IsBusy;

    partial void OnReportChanged(FileReport? value) => OnPropertyChanged(string.Empty);
    partial void OnIsBusyChanged(bool value) => OnPropertyChanged(nameof(CanUploadVt));

    /// <summary>Shows a saved analysis; false when another one is running.</summary>
    public bool OpenSaved(FileReport report, string jsonPath)
    {
        if (IsBusy) return false;
        (Report, ReportJsonPath, Status) = (report, jsonPath, "Kayıtlı analiz");
        return true;
    }

    public async Task AnalyzeAsync(string path)
    {
        if (IsBusy) return;
        IsBusy = true;
        (Report, ReportJsonPath) = (null, null);
        try
        {
            if (!EnginesInUse.IsWarm) Status = "ClamAV imzaları yükleniyor… (10–30 sn)";
            var started = DateTimeOffset.Now;
            var report = await EnginesInUse.UseAsync(async set =>
            {
                Status = $"Analiz ediliyor: {Path.GetFileName(path)}";
                return await Task.Run(() => new FileAnalyzer(set.Engines, Services.Vt(), set.Missing).AnalyzeAsync(path, CancellationToken.None));
            }, CancellationToken.None);
            Report = report;
            Save(report, started);
            Status = $"Bitti: {FileAnalyzer.VerdictText(report)}";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Status = "Dosya okunamadı: " + e.Message;
        }
        catch (Exception e) { Status = "Analiz hatayla durdu: " + e.Message; } // started from the context menu, nobody waits for this task
        finally { IsBusy = false; }
    }

    void Save(FileReport r, DateTimeOffset started)
    {
        var target = new TargetResult(r.Facts.Path, r.Facts.Sha256, r.Verdict, r.Reasons,
            r.Engines.SelectMany(e => e.Detections).ToList(), r.Heuristics, r.Vt);
        var scan = new ScanReport(Guid.NewGuid(), ScanKind.File, started, DateTimeOffset.Now, [target], r.Engines, [], [], [],
            new ScanStats(1, 0, r is { Verdict: Verdict.Clean, IsIncomplete: false } ? 1 : 0), r);
        ReportJsonPath = Services.Reports.Save(scan);
    }

    [RelayCommand]
    async Task BrowseAsync()
    {
        var dlg = new Microsoft.Win32.OpenFileDialog { Title = "Analiz edilecek dosyayı seç" };
        if (dlg.ShowDialog() == true) await AnalyzeAsync(dlg.FileName);
    }

    [RelayCommand]
    void OpenReport()
    {
        if (ReportJsonPath != null) Services.OpenUnelevated(Path.ChangeExtension(ReportJsonPath, ".html"));
        else Status = "Kaydedilmiş bir rapor yok.";
    }

    [RelayCommand]
    void OpenVt()
    {
        if (Report?.Vt?.Permalink is { } u) Services.OpenUnelevated(u);
    }

    [RelayCommand]
    async Task UploadVtAsync()
    {
        if (Report is null) return;
        if (!await MainWindow.Instance.AskAsync("VirusTotal'a yüklensin mi?",
                $"{Report.Facts.Path}\n\nYüklenen dosyalar ücretli VirusTotal kullanıcıları tarafından indirilebilir. Kişisel belge yükleme.", "Yükle")) return;
        var vt = Services.Vt();
        if (vt is null) { Status = "VirusTotal API anahtarı yok."; return; }
        IsBusy = true;
        try
        {
            var progress = new Progress<string>(s => Status = s);
            var started = DateTimeOffset.Now;
            var result = await vt.UploadAndWaitAsync(Report.Facts.Path, progress, CancellationToken.None);
            Report = FileAnalyzer.WithVt(Report, result);
            Save(Report, started);
            Status = result.Status == VtStatus.Found ? $"VirusTotal sonucu geldi: {FileAnalyzer.VerdictText(Report)}" : result.Error ?? "VirusTotal kullanılamadı";
        }
        finally { IsBusy = false; }
    }
}
