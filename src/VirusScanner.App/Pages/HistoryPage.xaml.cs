using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using VirusScanner.Core.Reports;

namespace VirusScanner.App.Pages;

public partial class HistoryPage : UserControl
{
    public HistoryPage()
    {
        InitializeComponent();
        Loaded += (_, _) => Grid.ItemsSource = Services.Reports.List();
    }

    void Open(object sender, RoutedEventArgs e)
    {
        if (Grid.SelectedItem is ReportInfo r) Services.OpenUnelevated(Path.ChangeExtension(r.JsonPath, ".html"));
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
        Block("Yeni başlangıç öğeleri", d.NewPersistence.Select(p => $"{p.Kind}: {p.Name} — {p.Command}"));
        Block("Komutu değişen başlangıç öğeleri", d.ChangedPersistence.Select(p => $"{p.Kind}: {p.Name} — {p.Command}"));
        Block("Kaldırılmış başlangıç öğeleri", d.RemovedPersistence.Select(p => $"{p.Kind}: {p.Name}"));
        DiffTitle.Text = $"{sel[0].StartedAt.ToLocalTime():dd.MM HH:mm} → {sel[1].StartedAt.ToLocalTime():dd.MM HH:mm}";
        DiffText.Text = sb.ToString();
        DiffPanel.Visibility = Visibility.Visible;
    }
}
