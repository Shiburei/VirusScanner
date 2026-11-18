using System.Windows;
using System.Windows.Controls;
using System.Windows.Navigation;

namespace VirusScanner.App.Pages;

public partial class SettingsPage : UserControl
{
    public SettingsPage()
    {
        InitializeComponent();
        Loaded += (_, _) => Refresh();
    }

    void Refresh() => VtState.Text = Services.Keys.Load() is null
        ? "Anahtar girilmedi: VirusTotal özellikleri kapalı."
        : "Anahtar kayıtlı (Windows DPAPI ile şifreli saklanıyor).";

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
