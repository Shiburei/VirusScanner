using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Navigation;
using VirusScanner.Core;
using VirusScanner.Core.Engines;
using VirusScanner.Core.Reports;
using VirusScanner.Core.Scanning;
using VirusScanner.Core.SystemInfo;

namespace VirusScanner.App.Pages;

public sealed record EngineInfo(string Name, string State, string Detail, Uri? Link);

public partial class DashboardPage : UserControl
{
    const string DefaultScannerSource = @"C:\Users\Bora\Desktop\Programs\- Utilities\Usefull Programs\Scanners";

    public DashboardPage()
    {
        InitializeComponent();
        Loaded += async (_, _) => await RefreshAsync();
        ScanPage.Vm.PropertyChanged += async (_, e) => { if (e.PropertyName == nameof(ScanPage.Vm.IsRunning) && IsLoaded) await RefreshAsync(); };
        Services.UpdateStatusChanged += () => Dispatcher.InvokeAsync(async () =>
        {
            UpdateStatus.Text = UpdateStatusText();
            UpdateBtn.IsEnabled = !Services.Updating;
            if (_status?.Action == PcAction.Update) StatusBtn.IsEnabled = !Services.Updating;
            if (!Services.Updating && IsLoaded) await RefreshAsync();
        });
    }

    public async Task RefreshAsync()
    {
        var (active, detail) = await Task.Run(RealtimeProtectionCheck.Get);
        RtBanner.Visibility = active ? Visibility.Collapsed : Visibility.Visible;
        RtOk.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
        RtDetail.Text = detail;
        RtOkText.Text = "Gerçek zamanlı koruma açık: " + detail;

        ShowStatus(await Task.Run(() =>
        {
            var exclusions = new Exclusions(Services.Paths);
            // Some scanners report a registry key or no path at all; only a real file can be seen to be gone.
            bool Handled(TargetResult f) => f.Sha256 != null && exclusions.IsExcludedHash(f.Sha256)
                || Path.IsPathFullyQualified(f.Path) && (!File.Exists(f.Path) && !Directory.Exists(f.Path) || exclusions.IsExcludedPath(f.Path));
            return ScanHistory.Evaluate(Services.Reports.LoadAll(), Services.Updates.State.ClamAv, Handled, DateTimeOffset.Now);
        }));

        EngineGrid.ItemsSource = await Task.Run(Inventory);
        UpdateStatus.Text = UpdateStatusText();
    }

    PcStatus? _status;

    static SystemScanPage ScanPage => MainWindow.Instance.Page<SystemScanPage>("system");

    void ShowStatus(PcStatus s)
    {
        _status = s;
        var running = ScanPage.Vm.IsRunning;
        StatusTitle.Text = running ? "Tarama sürüyor" : s.Title;
        StatusDetail.Text = running ? "İlerlemeyi Sistem Taraması sayfasında görebilirsin." : s.Detail;
        StatusBadge.Background = running ? (Brush)FindResource("AccentFillColorDefaultBrush")
            : (Brush)FindResource(s.Level switch { PcLevel.Ok => "CleanBrush", PcLevel.Attention => "SuspiciousBrush", _ => "MaliciousBrush" });
        StatusIcon.Text = running ? "\uE895" : s.Level == PcLevel.Ok ? "\uE73E" : "\uE7BA"; // sync, check mark, warning
        StatusBtn.Content = running ? "Taramayı göster" : s.Action switch
        {
            PcAction.ShowFindings => "Bulguları göster",
            PcAction.Update => "İmzaları güncelle",
            _ => "Şimdi tara",
        };
        StatusBtn.IsEnabled = running || s.Action != PcAction.Update || !Services.Updating;
        StatusBtn.Visibility = Visibility.Visible;
    }

    void DoNext(object sender, RoutedEventArgs e)
    {
        if (_status is not { } s) return;
        if (s.Action == PcAction.Update && !ScanPage.Vm.IsRunning) { Update(sender, e); return; }
        var vm = ScanPage.Vm;
        MainWindow.Instance.Navigate("system");
        if (vm.IsRunning) return;
        if (s.Action == PcAction.ShowFindings) vm.OpenSaved(s.ReportPath!);
        else _ = vm.StartProfileAsync(s.Action == PcAction.FlashScan ? ScanKind.Flash : ScanKind.Quick);
    }

    static string FileInfoText(string path)
    {
        var v = EngineLocator.VersionOf(path);
        var age = (DateTime.Now - File.GetLastWriteTime(path)).Days;
        return $"{v} · dosya tarihi {File.GetLastWriteTime(path):dd.MM.yyyy}{(age > 90 ? " · eski olabilir" : "")}";
    }

    static List<EngineInfo> Inventory()
    {
        var p = Services.Paths;
        var list = new List<EngineInfo>();
        var clam = EngineLocator.ClamAvDir();
        var db = clam is null ? null : new DirectoryInfo(Path.Combine(clam, "database")).GetFiles("*.c?d").OrderByDescending(f => f.LastWriteTime).FirstOrDefault();
        list.Add(new("ClamAV", clam is null ? "Yok" : "Hazır", db is null ? "imza yok" : $"imzalar {db.LastWriteTime:dd.MM.yyyy HH:mm}", null));
        var yara = EngineLocator.YaraExe();
        var rules = EngineFactory.CompiledRulesPath(p);
        list.Add(new("YARA", yara is null ? "Yok" : File.Exists(rules) ? "Hazır" : "Kurallar yok", File.Exists(rules) ? $"kurallar {File.GetLastWriteTime(rules):dd.MM.yyyy HH:mm}" : "Güncelle'ye bas", null));
        list.Add(new("nmap", EngineLocator.Nmap() is null ? "Yok" : "Hazır", EngineLocator.Nmap() ?? "", null));
        foreach (var (name, pattern, url) in ToolLinks)
        {
            var exe = EngineLocator.InEngines(p, pattern);
            list.Add(new(name, exe is null ? "Yok" : "Hazır", exe is null ? "engines klasöründe yok" : FileInfoText(exe), url is null ? null : new Uri(url)));
        }
        return list;
    }

    public static readonly (string Name, string Pattern, string? Url)[] ToolLinks =
    [
        ("MSRT", "Windows-KB890830-x64*.exe", null),
        ("KVRT", "KVRT*.exe", null),
        ("AdwCleaner", "adwcleaner*.exe", "https://www.malwarebytes.com/adwcleaner"),
        ("HitmanPro", "HitmanPro*.exe", "https://www.hitmanpro.com/en-us/downloads"),
        ("ESET Online Scanner", "esetonlinescanner*.exe", "https://www.eset.com/int/home/online-scanner/"),
        ("Housecall", "HousecallLauncher*.exe", "https://www.trendmicro.com/en_us/forHome/products/housecall.html"),
    ];

    static string UpdateStatusText()
    {
        var s = Services.Updates.State;
        string T(DateTimeOffset? d) => d?.ToLocalTime().ToString("dd.MM HH:mm") ?? "hiç";
        var times = $"Son güncelleme — ClamAV: {T(s.ClamAv)} · YARA: {T(s.Yara)} · IP listeleri: {T(s.Intel)}";
        return Services.UpdateStatus.Length == 0 ? times : $"{(Services.Updating ? "Güncelleniyor: " : "")}{Services.UpdateStatus}\n{times}";
    }

    void Update(object sender, RoutedEventArgs e) => _ = Services.RunUpdatesAsync(force: true);

    async void ImportScanners(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog
        {
            Title = "Tarayıcı exe'lerinin bulunduğu klasörü seç",
            InitialDirectory = Directory.Exists(DefaultScannerSource) ? DefaultScannerSource : null,
        };
        if (dlg.ShowDialog() != true) return;
        var n = EngineSetup.CopyUserScanners(Services.Paths, dlg.FolderName);
        await MainWindow.Instance.AskAsync("Tarayıcılar kopyalandı", $"{n} dosya engines klasörüne kopyalandı (orijinallere dokunulmadı).", "Tamam", no: null);
        await RefreshAsync();
    }

    void OpenLink(object sender, RequestNavigateEventArgs e) => Services.OpenUnelevated(e.Uri.AbsoluteUri);
}
