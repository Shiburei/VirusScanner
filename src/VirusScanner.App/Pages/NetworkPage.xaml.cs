using System.Windows.Controls;
using VirusScanner.App.ViewModels;

namespace VirusScanner.App.Pages;

public partial class NetworkPage : UserControl
{
    public NetworkPage()
    {
        InitializeComponent();
        var vm = new NetworkViewModel();
        DataContext = vm;
        Loaded += (_, _) => vm.CheckNmap();
    }

    void OpenLink(object sender, System.Windows.Navigation.RequestNavigateEventArgs e) => Services.OpenUnelevated(e.Uri.AbsoluteUri);
}
