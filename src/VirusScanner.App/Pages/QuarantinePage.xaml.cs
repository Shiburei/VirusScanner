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

    List<QuarantineItem> Selected() => Grid.SelectedItems.Cast<QuarantineItem>().ToList();

    void Restore(object sender, RoutedEventArgs e)
    {
        var sel = Selected();
        if (sel.Count == 0) return;
        if (MessageBox.Show($"{sel.Count} dosya orijinal yerine geri yüklenecek. Zararlı olabilirler. Devam edilsin mi?", "Geri yükle",
                MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        var done = new List<string>();
        foreach (var i in sel)
        {
            try { done.Add(_q.Restore(i.Id)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { done.Add($"Hata ({i.OriginalPath}): {ex.Message}"); }
        }
        Status.Text = "Geri yüklendi: " + string.Join(", ", done);
        Refresh();
    }

    void Delete(object sender, RoutedEventArgs e)
    {
        var sel = Selected();
        if (sel.Count == 0) return;
        if (MessageBox.Show($"{sel.Count} dosya kalıcı olarak silinecek ve geri alınamaz.", "Kalıcı sil",
                MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        foreach (var i in sel) _q.Delete(i.Id);
        Status.Text = $"{sel.Count} dosya silindi.";
        Refresh();
    }
}
