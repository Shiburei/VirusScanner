using System.Globalization;
using System.Windows;
using System.Windows.Markup;
using VirusScanner.Core;

namespace VirusScanner.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Turkish numbers to match the Turkish texts, also on an English Windows. Only the numbers: the whole Turkish culture would also
        // change how "i" and "I" are compared. Bindings do not look at the thread's culture but at the element's language.
        var culture = (CultureInfo)CultureInfo.CurrentCulture.Clone();
        culture.NumberFormat = CultureInfo.GetCultureInfo("tr-TR").NumberFormat;
        CultureInfo.CurrentCulture = CultureInfo.DefaultThreadCurrentCulture = culture;
        FrameworkElement.LanguageProperty.OverrideMetadata(typeof(FrameworkElement), new FrameworkPropertyMetadata(XmlLanguage.GetLanguage("tr-TR")));
        AppPaths.Default.EnsureCreated();
        DispatcherUnhandledException += (_, ex) =>
        {
            // a Windows box on purpose: the app's own window may be what broke
            MessageBox.Show(ex.Exception.Message, "VirusScanner — beklenmeyen hata", MessageBoxButton.OK, MessageBoxImage.Error);
            ex.Handled = true;
        };

        var main = new MainWindow();
        MainWindow = main;
        main.Show();
        main.HandleArgs(e.Args);
    }
}
