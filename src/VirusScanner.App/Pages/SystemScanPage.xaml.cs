using System.Windows.Controls;
using VirusScanner.App.ViewModels;

namespace VirusScanner.App.Pages;

public partial class SystemScanPage : UserControl
{
    public SystemScanViewModel Vm { get; } = new();

    public SystemScanPage()
    {
        InitializeComponent();
        DataContext = Vm;
        Loaded += (_, _) => { if (!Vm.IsRunning) Vm.RefreshEngines(); };
    }
}
