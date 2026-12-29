using System.IO;
using System.Windows;
using System.Windows.Controls;
using VirusScanner.App.ViewModels;

namespace VirusScanner.App.Pages;

public partial class FileAnalysisPage : UserControl
{
    readonly FileAnalysisViewModel _vm = new();

    public FileAnalysisPage()
    {
        InitializeComponent();
        DataContext = _vm;
    }

    public Task AnalyzeAsync(string path) => _vm.AnalyzeAsync(path);
    public bool OpenSaved(Core.Analysis.FileReport report, string jsonPath) => _vm.OpenSaved(report, jsonPath);

    // Works when not elevated (debugging); the elevated window receives drops via WM_DROPFILES in MainWindow.
    void OnDragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    void OnDrop(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] { Length: > 0 } files && File.Exists(files[0]))
            _ = _vm.AnalyzeAsync(files[0]);
    }
}
