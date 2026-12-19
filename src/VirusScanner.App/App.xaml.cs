using System.Windows;
using VirusScanner.Core;

namespace VirusScanner.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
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
