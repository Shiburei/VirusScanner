using System.Windows;
using System.Windows.Controls;
using System.Windows.Navigation;
using VirusScanner.Core.Scanning;

namespace VirusScanner.App.Pages;

public partial class SettingsPage : UserControl
{
    public SettingsPage()
    {
        InitializeComponent();
        Loaded += (_, _) => Refresh();
    }

    void Refresh()
    {
        VtState.Text = Services.Keys.Load() is null
            ? "Anahtar girilmedi: VirusTotal özellikleri kapalı."
            : "Anahtar kayıtlı (Windows DPAPI ile şifreli saklanıyor).";
        var ex = new Exclusions(Services.Paths);
        ExclusionList.ItemsSource = ex.Paths.Select(p => "Klasör: " + p).Concat(ex.Hashes.Select(h => "Hash: " + h)).ToList();
    }

    void AddExclusion(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog { Title = "Taramalarda atlanacak klasörü seç" };
        if (dlg.ShowDialog() != true) return;
        new Exclusions(Services.Paths).AddPath(dlg.FolderName);
        Refresh();
    }

    void RemoveExclusion(object sender, RoutedEventArgs e)
    {
        var ex = new Exclusions(Services.Paths);
        foreach (string item in ExclusionList.SelectedItems.Cast<string>().ToList())
        {
            if (item.StartsWith("Klasör: ")) ex.RemovePath(item["Klasör: ".Length..]);
            else if (item.StartsWith("Hash: ")) ex.RemoveHash(item["Hash: ".Length..]);
        }
        Refresh();
    }

    void SaveKey(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(VtKey.Password)) return;
        Services.Keys.Save(VtKey.Password);
        VtKey.Clear();
        Refresh();
    }

    void DeleteKey(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show("Kayıtlı VirusTotal anahtarı silinsin mi?", "Ayarlar", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
        Services.Keys.Delete();
        Refresh();
    }

    void OpenLink(object sender, RequestNavigateEventArgs e) => Services.OpenUnelevated(e.Uri.AbsoluteUri);
}
