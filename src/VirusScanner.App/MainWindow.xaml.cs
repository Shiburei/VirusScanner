using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using VirusScanner.App.Pages;

namespace VirusScanner.App;

public partial class MainWindow : Window
{
    readonly Dictionary<string, FrameworkElement> _pages = [];
    public static MainWindow Instance { get; private set; } = null!;

    public MainWindow()
    {
        InitializeComponent();
        Instance = this;
        VersionText.Text = $"Sürüm {typeof(MainWindow).Assembly.GetName().Version?.ToString(3)}";
        UpdateLogo();
        // ThemeMode="System" restyles controls live; the logo bitmap follows the same switch here
        Microsoft.Win32.SystemEvents.UserPreferenceChanged += (_, _) => Dispatcher.Invoke(UpdateLogo);
        SourceInitialized += (_, _) => EnableElevatedFileDrop();
        Loaded += (_, _) =>
        {
            if (Nav.SelectedIndex < 0) Nav.SelectedIndex = 0;
            FirstRun.MaybeAskVtKey(this);
            _ = Services.RunUpdatesAsync(force: false);
        };
    }

    void UpdateLogo()
    {
        // AppsUseLightTheme = 0 means dark mode; missing value means light (Windows default)
        var light = Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is not 0;
        Logo.Source = new System.Windows.Media.Imaging.BitmapImage(new Uri($"pack://application:,,,/logo-{(light ? "light" : "dark")}.png"));
    }

    public T Page<T>(string tag) where T : FrameworkElement, new()
    {
        if (!_pages.TryGetValue(tag, out var p)) _pages[tag] = p = new T();
        return (T)p;
    }

    FrameworkElement Create(string tag) => tag switch
    {
        "dashboard" => Page<DashboardPage>("dashboard"),
        "system" => Page<SystemScanPage>("system"),
        "file" => Page<FileAnalysisPage>("file"),
        "network" => Page<NetworkPage>("network"),
        "quarantine" => Page<QuarantinePage>("quarantine"),
        "history" => Page<HistoryPage>("history"),
        "settings" => Page<SettingsPage>("settings"),
        _ => Page<ComingSoonPage>(tag),
    };

    void Nav_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Nav.SelectedItem is ListBoxItem { Tag: string tag }) Host.Content = Create(tag);
    }

    public void Navigate(string tag)
    {
        foreach (ListBoxItem i in Nav.Items)
            if ((string)i.Tag == tag) { Nav.SelectedItem = i; return; }
    }

    public void HandleArgs(string[] args)
    {
        for (int i = 0; i + 1 < args.Length; i++)
        {
            if (args[i] == "--analyze") { AnalyzeFile(args[i + 1]); return; }
            if (args[i] == "--scan")
            {
                Navigate("system");
                _ = Page<SystemScanPage>("system").Vm.StartCustomAsync(args[i + 1]);
                return;
            }
        }
    }

    TaskCompletionSource<bool>? _vtAnswer;

    public Task<bool> AskVirusTotalAsync(int files, string time, DateTime end)
    {
        (VtFiles.Text, VtTime.Text, VtEnd.Text) = ($"{files}", time, $"{end:HH:mm}");
        _vtAnswer = new();
        VtQuestion.Visibility = Visibility.Visible;
        if (WindowState == WindowState.Minimized) SystemCommands.RestoreWindow(this);
        Activate(); // the scan waits for the answer, so the taskbar button blinks when another program is in front
        VtYes.Focus();
        return _vtAnswer.Task;
    }

    void VtAnswer(object sender, RoutedEventArgs e)
    {
        VtQuestion.Visibility = Visibility.Collapsed;
        _vtAnswer?.TrySetResult(sender == VtYes);
    }

    public void AnalyzeFile(string path)
    {
        Navigate("file");
        _ = Page<FileAnalysisPage>("file").AnalyzeAsync(path);
    }

    // --- Drag & drop into an elevated window ---
    // Explorer runs at medium integrity; UIPI blocks OLE drag-drop into an admin window.
    // The legacy WM_DROPFILES path works once the messages are allowed through the filter.
    const int WM_DROPFILES = 0x0233, WM_COPYDATA = 0x004A, WM_COPYGLOBALDATA = 0x0049;

    void EnableElevatedFileDrop()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        foreach (var m in new[] { WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA })
            ChangeWindowMessageFilterEx(hwnd, (uint)m, 1 /* MSGFLT_ALLOW */, IntPtr.Zero);
        DragAcceptFiles(hwnd, true);
        HwndSource.FromHwnd(hwnd)!.AddHook(WndProc);
    }

    IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg != WM_DROPFILES) return IntPtr.Zero;
        try
        {
            var count = DragQueryFile(wParam, 0xFFFFFFFF, null, 0);
            if (count > 0)
            {
                var len = DragQueryFile(wParam, 0, null, 0);
                var sb = new StringBuilder((int)len + 1);
                DragQueryFile(wParam, 0, sb, len + 1);
                OnFileDropped(sb.ToString());
            }
        }
        finally { DragFinish(wParam); }
        handled = true;
        return IntPtr.Zero;
    }

    void OnFileDropped(string path)
    {
        if (System.IO.File.Exists(path)) AnalyzeFile(path);
        else MessageBox.Show(this, "Dosya analizi için bir dosya bırak (klasör değil).", "VirusScanner");
    }

    [DllImport("user32.dll")] static extern bool ChangeWindowMessageFilterEx(IntPtr hwnd, uint msg, uint action, IntPtr changeInfo);
    [DllImport("shell32.dll")] static extern void DragAcceptFiles(IntPtr hwnd, bool accept);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern uint DragQueryFile(IntPtr hDrop, uint iFile, StringBuilder? lpszFile, uint cch);
    [DllImport("shell32.dll")] static extern void DragFinish(IntPtr hDrop);
}
