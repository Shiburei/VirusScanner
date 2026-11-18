using System.Windows.Controls;
using VirusScanner.App.ViewModels;

namespace VirusScanner.App.Pages;

public partial class NetworkPage : UserControl
{
    public NetworkPage()
    {
        InitializeComponent();
        DataContext = new NetworkViewModel();
    }
}
