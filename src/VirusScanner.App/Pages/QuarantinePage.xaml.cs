using System.IO;
using System.Windows;
using System.Windows.Controls;
using VirusScanner.Core.Remediation;

namespace VirusScanner.App.Pages;

public partial class QuarantinePage : UserControl
{
    readonly Quarantine _q = new(Services.Paths);

    public QuarantinePage()
    {
        InitializeComponent();
        Loaded += (_, _) => Refresh();
    }

    void Refresh() => Grid.ItemsSource = _q.List();

    void SelectionChanged(object sender, SelectionChangedEventArgs e) => RestoreBtn.IsEnabled = DeleteBtn.IsEnabled = Grid.SelectedItems.Count > 0;

    List<QuarantineItem> Selected() => Grid.SelectedItems.Cast<QuarantineItem>().ToList();

    async void Restore(object sender, RoutedEventArgs e)
    {
        var sel = Selected();
        if (sel.Count == 0) return;
        if (!await MainWindow.Instance.AskAsync("Geri yüklensin mi?", $"{sel.Count} dosya orijinal yerine geri yüklenecek. Zararlı olabilirler.", "Geri yükle")) return;
        var done = new List<string>();
        foreach (var i in sel)
        {
            try { done.Add(_q.Restore(i.Id)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { done.Add($"Hata ({i.OriginalPath}): {ex.Message}"); }
        }
        Status.Text = "Geri yüklendi: " + string.Join(", ", done);
        Refresh();
    }

    async void Delete(object sender, RoutedEventArgs e)
    {
        var sel = Selected();
        if (sel.Count == 0) return;
        if (!await MainWindow.Instance.AskAsync("Kalıcı olarak silinsin mi?", $"{sel.Count} dosya kalıcı olarak silinecek ve geri alınamaz.", "Kalıcı sil")) return;
        foreach (var i in sel) _q.Delete(i.Id);
        Status.Text = $"{sel.Count} dosya silindi.";
        Refresh();
    }
}
