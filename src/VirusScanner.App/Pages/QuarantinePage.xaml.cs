using System.IO;
using System.Windows;
using System.Windows.Controls;
using VirusScanner.Core.Remediation;
using VirusScanner.Core.Reports;

namespace VirusScanner.App.Pages;

public partial class QuarantinePage : UserControl
{
    readonly Quarantine _q = new(Services.Paths);
    readonly PersistenceRemover _remover = new(Services.Paths);

    public QuarantinePage()
    {
        InitializeComponent();
        Loaded += (_, _) => Refresh();
    }

    void Refresh()
    {
        Grid.ItemsSource = _q.List();
        var removed = _remover.Undoable();
        Removed.ItemsSource = removed;
        RemovedPanel.Visibility = removed.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    void RemovedSelectionChanged(object sender, SelectionChangedEventArgs e) => UndoBtn.IsEnabled = Removed.SelectedItems.Count > 0;

    async void UndoRemoval(object sender, RoutedEventArgs e)
    {
        var sel = Removed.SelectedItems.Cast<RemovalRecord>().ToList();
        if (sel.Count == 0) return;
        if (!await MainWindow.Instance.AskAsync("Geri alınsın mı?", "Bu öğeler yeniden otomatik başlayacak. Zararlı olabilirler:\n\n"
                + string.Join("\n", sel.Select(r => $"{Labels.Text(r.Entry.Kind)}: {r.Entry.DisplayName} — {r.Entry.Command}")), "Geri al")) return;
        var done = new List<string>();
        foreach (var r in sel)
        {
            try { await Task.Run(() => _remover.Undo(r.Id)); done.Add(r.Entry.DisplayName); } // schtasks can take a while
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or KeyNotFoundException or System.Security.SecurityException)
            { done.Add($"Hata ({r.Entry.DisplayName}): {ex.Message}"); }
        }
        Status.Text = "Geri alındı: " + string.Join(", ", done);
        Refresh();
    }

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
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OutOfMemoryException) { done.Add($"Hata ({i.OriginalPath}): {ex.Message}"); }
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
