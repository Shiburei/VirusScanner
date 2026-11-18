using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;

namespace VirusScanner.App;

public static class FirstRun
{
    static string Marker => Path.Combine(Services.Paths.Data, "vt-prompted");

    /// <summary>Asks for the VirusTotal key once (spec S15). Skipping leaves VT features off.</summary>
    public static void MaybeAskVtKey(Window owner)
    {
        if (Services.Keys.Load() != null || File.Exists(Marker)) return;
        File.WriteAllText(Marker, DateTimeOffset.Now.ToString("O"));
        var key = AskKey(owner);
        if (!string.IsNullOrWhiteSpace(key)) Services.Keys.Save(key);
    }

    public static string? AskKey(Window owner)
    {
        var box = new TextBox { Margin = new Thickness(0, 8, 0, 8), MinWidth = 420 };
        var link = new Hyperlink(new Run("virustotal.com'da ücretsiz hesap aç ve API anahtarını kopyala"))
            { NavigateUri = new Uri("https://www.virustotal.com/gui/my-apikey") };
        link.RequestNavigate += (_, e) => Services.OpenUnelevated(e.Uri.AbsoluteUri);
        var ok = new Button { Content = "Kaydet", IsDefault = true, MinWidth = 90, Margin = new Thickness(0, 0, 8, 0) };
        var skip = new Button { Content = "Şimdilik geç", IsCancel = true, MinWidth = 90 };
        var w = new Window
        {
            Title = "VirusTotal API anahtarı", Owner = owner, SizeToContent = SizeToContent.WidthAndHeight,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize,
            Content = new StackPanel
            {
                Margin = new Thickness(20),
                Children =
                {
                    new TextBlock { Text = "VirusTotal API anahtarını gir (boş bırakırsan VirusTotal özellikleri kapalı kalır).", TextWrapping = TextWrapping.Wrap, MaxWidth = 440 },
                    new TextBlock(link) { Margin = new Thickness(0, 6, 0, 0) },
                    box,
                    new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Children = { ok, skip } },
                },
            },
        };
        ok.Click += (_, _) => w.DialogResult = true;
        return w.ShowDialog() == true ? box.Text.Trim() : null;
    }
}
