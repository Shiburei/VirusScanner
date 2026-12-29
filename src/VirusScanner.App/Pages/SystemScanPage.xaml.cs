using System.Windows;
using System.Windows.Controls;
using System.Windows.Shell;
using VirusScanner.App.ViewModels;

namespace VirusScanner.App.Pages;

public partial class SystemScanPage : UserControl
{
    public SystemScanViewModel Vm { get; } = new();

    public SystemScanPage()
    {
        InitializeComponent();
        DataContext = Vm;
        Loaded += (_, _) => { if (!Vm.IsRunning) Vm.RefreshEngines(keepTicks: true); };
        Vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(Vm.Percent) or nameof(Vm.IsIndeterminate) or nameof(Vm.IsRunning) or nameof(Vm.IsPaused)) UpdateTaskbar();
        };
    }

    /// <summary>Mirrors scan progress on the taskbar button and window title, so it shows while minimised or on another page.</summary>
    void UpdateTaskbar()
    {
        if (Application.Current.MainWindow is not { } w) return;
        var bar = w.TaskbarItemInfo ??= new TaskbarItemInfo();
        bar.ProgressState = !Vm.IsRunning ? TaskbarItemProgressState.None
            : Vm.IsPaused ? TaskbarItemProgressState.Paused
            : Vm.IsIndeterminate ? TaskbarItemProgressState.Indeterminate
            : TaskbarItemProgressState.Normal;
        bar.ProgressValue = Vm.Percent / 100;
        w.Title = Vm.IsRunning && !Vm.IsIndeterminate ? $"%{(int)Vm.Percent} – VirusScanner" : "VirusScanner";
    }
}
