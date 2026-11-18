using System.Diagnostics;
using System.Net.Http;
using VirusScanner.Core;
using VirusScanner.Core.Reports;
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

    /// <summary>Opens a file/URL through Explorer so the browser does not inherit our admin token.</summary>
    public static void OpenUnelevated(string target) =>
        Process.Start(new ProcessStartInfo("explorer.exe") { ArgumentList = { target }, UseShellExecute = false });
}
