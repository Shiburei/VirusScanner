using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using VirusScanner.Core;
using VirusScanner.Core.Reports;

namespace VirusScanner.App.Pages;

public partial class HistoryPage : UserControl
{
    public HistoryPage()
    {
        InitializeComponent();
        Loaded += (_, _) => Grid.ItemsSource = Services.Reports.List();
    }

    void SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        OpenBtn.IsEnabled = HtmlBtn.IsEnabled = Grid.SelectedItems.Count == 1;
        CompareBtn.IsEnabled = Grid.SelectedItems.Count == 2;
    }

    void Open(object sender, RoutedEventArgs e)
    {
        if (Grid.SelectedItem is not ReportInfo r) { Status.Text = "Önce bir rapor seç."; return; }
        Status.Text = "";
        var w = MainWindow.Instance;
        switch (r.Kind)
        {
            case ScanKind.Network: OpenHtml(sender, e); break; // the network page only shows a scan that just ran
            case ScanKind.File:
                if (Services.Reports.Load(r.JsonPath).File is not { } file) OpenHtml(sender, e);
                else if (w.Page<FileAnalysisPage>("file").OpenSaved(file, r.JsonPath)) w.Navigate("file");
                else Status.Text = "Bir dosya analizi sürüyor; bitince tekrar dene ya da HTML olarak aç.";
                break;
            default:
                var vm = w.Page<SystemScanPage>("system").Vm;
                if (vm.IsRunning) { Status.Text = "Bir tarama sürüyor; bitince tekrar dene ya da HTML olarak aç."; break; }
                vm.OpenSaved(r.JsonPath);
                w.Navigate("system");
                break;
        }
    }

    void OpenHtml(object sender, RoutedEventArgs e)
    {
        if (Grid.SelectedItem is ReportInfo r) Services.OpenUnelevated(Path.ChangeExtension(r.JsonPath, ".html"));
        else Status.Text = "Önce bir rapor seç.";
    }

    void Compare(object sender, RoutedEventArgs e)
    {
        var sel = Grid.SelectedItems.Cast<ReportInfo>().OrderBy(r => r.StartedAt).ToList();
        if (sel.Count != 2) { Status.Text = "Ctrl ile tam olarak iki rapor seç."; return; }
        var d = ReportDiff.Compare(Services.Reports.Load(sel[0].JsonPath), Services.Reports.Load(sel[1].JsonPath));
        var sb = new StringBuilder();
        void Block(string title, IEnumerable<string> lines)
        {
            var l = lines.ToList();
            sb.AppendLine($"{title} ({l.Count})");
            foreach (var x in l) sb.AppendLine("  " + x);
            sb.AppendLine();
        }
        Block("Yeni tehditler", d.NewThreats.Select(t => $"{t.Path} — {string.Join("; ", t.Reasons)}"));
        Block("Artık görülmeyen tehditler", d.ResolvedThreats.Select(t => t.Path));
        Block("Yeni başlangıç öğeleri", d.NewPersistence.Select(p => $"{Labels.Text(p.Kind)}: {p.DisplayName} — {p.Command}"));
        Block("Komutu değişen başlangıç öğeleri", d.ChangedPersistence.Select(p => $"{Labels.Text(p.Kind)}: {p.DisplayName} — {p.Command}"));
        Block("Kaldırılmış başlangıç öğeleri", d.RemovedPersistence.Select(p => $"{Labels.Text(p.Kind)}: {p.DisplayName}"));
        DiffTitle.Text = $"{sel[0].StartedAt.ToLocalTime():dd.MM HH:mm} → {sel[1].StartedAt.ToLocalTime():dd.MM HH:mm}";
        DiffText.Text = sb.ToString();
        DiffPanel.Visibility = Visibility.Visible;
    }
}
