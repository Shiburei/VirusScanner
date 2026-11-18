using System.Diagnostics;
using System.Net.Http;
using VirusScanner.Core;
using System.IO;
using VirusScanner.Core.Reports;
using VirusScanner.Core.SystemInfo;
using VirusScanner.Core.VirusTotal;

namespace VirusScanner.App;

/// <summary>App-wide singletons. Kept static: one window, one user.</summary>
public static class Services
{
    public static AppPaths Paths => AppPaths.Default;
    public static ApiKeyStore Keys { get; } = new(AppPaths.Default);
    public static ReportStore Reports { get; } = new(AppPaths.Default);
    public static HttpClient Http { get; } = new() { Timeout = TimeSpan.FromMinutes(10) };

    public static VtClient? Vt() => VtClient.FromStore(Keys, Http);

    public static UpdateService Updates { get; } = new(AppPaths.Default, Http);
    public static string UpdateStatus { get; private set; } = "";
    public static bool Updating { get; private set; }
    public static event Action? UpdateStatusChanged;

    /// <summary>Runs due updates (or all, when forced) while the app is open; never scheduled in the background.</summary>
    public static async Task RunUpdatesAsync(bool force)
    {
        if (Updating) return;
        Updating = true;
        void Set(string s) { UpdateStatus = s; UpdateStatusChanged?.Invoke(); }
        try
        {
            var progress = new Progress<string>(Set);
            var lines = await Task.Run(() => Updates.RunAsync(force, progress, CancellationToken.None));
            Set(string.Join(" · ", lines));
        }
        catch (Exception e) when (e is HttpRequestException or IOException or InvalidOperationException)
        {
            Set("Güncelleme başarısız: " + e.Message);
        }
        finally { Updating = false; UpdateStatusChanged?.Invoke(); }
    }

    /// <summary>Opens a file/URL through Explorer so the browser does not inherit our admin token.</summary>
    public static void OpenUnelevated(string target) =>
        Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"))
            { ArgumentList = { target }, UseShellExecute = false });
}
