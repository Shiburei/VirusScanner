using System.Diagnostics;

namespace VirusScanner.Core.Engines;

public static class ExternalScanners
{
    public static IReadOnlyList<ISystemScanner> All { get; } = [new MsrtScanner(), new AdwCleanerScanner(), new HitmanProScanner(), new KvrtScanner()];

    /// <summary>/N = detect only. Only a Full profile gets /F: MSRT cannot target a folder, and its full scan takes hours.</summary>
    public static string[] MsrtArgs(ScanKind kind) => kind == ScanKind.Full ? ["/Q", "/F", "/N"] : ["/Q", "/N"];
}

public static class EngineSetup
{
    public static readonly string[] UserScannerPatterns =
        ["Windows-KB890830-x64*.exe", "adwcleaner*.exe", "esetonlinescanner*.exe", "HitmanPro*.exe", "HousecallLauncher*.exe"];

    /// <summary>Copies the user's scanners into engines\ (only when newer). The source folder is only read.</summary>
    public static int CopyUserScanners(AppPaths p, string sourceDir)
    {
        Directory.CreateDirectory(p.Engines);
        int copied = 0;
        foreach (var pattern in UserScannerPatterns)
            foreach (var src in Directory.Exists(sourceDir) ? Directory.GetFiles(sourceDir, pattern) : [])
            {
                var dst = Path.Combine(p.Engines, Path.GetFileName(src));
                if (File.Exists(dst) && File.GetLastWriteTimeUtc(dst) >= File.GetLastWriteTimeUtc(src)) continue;
                File.Copy(src, dst, overwrite: true);
                copied++;
            }
        return copied;
    }
}

public static class LaunchOnly
{
    /// <returns>null when started; otherwise a Turkish reason.</returns>
    public static string? Eset(AppPaths p) => Launch(p, "esetonlinescanner*.exe", "ESET");
    public static string? Housecall(AppPaths p) => Launch(p, "HousecallLauncher*.exe", "Trend Micro");

    static string? Launch(AppPaths p, string pattern, string vendor)
    {
        var exe = EngineLocator.InEngines(p, pattern);
        if (exe is null) return "engines klasöründe yok";
        if (SignatureGate.Check(exe, vendor) is { } why) return why;
        Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, WorkingDirectory = p.Engines });
        return null;
    }
}

/// <summary>
/// engines\ is user-writable while we run as admin, so every executable is re-verified right before it is started
/// (spec S23: "kullanmadan önce imzasını doğrula").
/// </summary>
public static class SignatureGate
{
    public static string? Check(string exe, string vendor)
    {
        var s = Analysis.SignatureChecker.Check(exe, onlineRevocation: false);
        if (s.Status == SignatureStatus.Valid && s.Signer?.Contains(vendor, StringComparison.OrdinalIgnoreCase) == true) return null;
        return $"imza doğrulanamadı ({s.Status}, {s.Signer ?? "imzalayan yok"}; beklenen: {vendor}); çalıştırılmadı";
    }
}

abstract class ExternalScannerBase : ISystemScanner
{
    public abstract string Name { get; }
    protected abstract string Pattern { get; }
    protected abstract string Vendor { get; }
    /// <returns>null when the exe is the expected product.</returns>
    protected virtual string? ProductCheck(string exe) => null;
    public bool IsAvailable(AppPaths p) => EngineLocator.InEngines(p, Pattern) != null;

    public async Task<EngineRun> RunAsync(AppPaths p, ScanKind kind, CancellationToken ct)
    {
        var exe = EngineLocator.InEngines(p, Pattern);
        if (exe is null) return new(Name, EngineStatus.Skipped, [], null, $"{Name} bulunamadı ({Pattern} engines klasöründe yok)");
        if (SignatureGate.Check(exe, Vendor) is { } why) return new(Name, EngineStatus.Failed, [], null, why);
        if (ProductCheck(exe) is { } wrong) return new(Name, EngineStatus.Failed, [], null, wrong + "; çalıştırılmadı");
        Directory.CreateDirectory(p.Logs);
        try { return await RunCoreAsync(p, exe, kind, ct); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return new(Name, EngineStatus.Failed, [], null, e.Message);
        }
    }

    protected abstract Task<EngineRun> RunCoreAsync(AppPaths p, string exe, ScanKind kind, CancellationToken ct);
    protected static string Stamp => DateTime.Now.ToString("yyyyMMdd-HHmmss");
}

/// <summary>MSRT: /N = detect only (MSRT never removes anything in this mode).</summary>
sealed class MsrtScanner : ExternalScannerBase
{
    public override string Name => "MSRT";
    protected override string Pattern => "Windows-KB890830-x64*.exe";
    protected override string Vendor => "Microsoft";
    // Microsoft signs other scanners too (MSERT); only the Malicious Software Removal Tool is MSRT.
    protected override string? ProductCheck(string exe) => SystemInfo.UpdateService.IsMsrt(exe);

    protected override async Task<EngineRun> RunCoreAsync(AppPaths p, string exe, ScanKind kind, CancellationToken ct)
    {
        var log = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "debug", "mrt.log");
        long start = File.Exists(log) ? new FileInfo(log).Length : 0;
        string[] args = ExternalScanners.MsrtArgs(kind);
        var r = await ProcessRunner.RunAsync(exe, args, TimeSpan.FromHours(3), ct);
        if (!File.Exists(log)) return new(Name, EngineStatus.Failed, [], null, "MSRT logu oluşmadı");
        byte[] tail;
        using (var fs = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            if (fs.Length < start) start = 0; // log rotated
            fs.Position = start;
            tail = new byte[fs.Length - start];
            fs.ReadExactly(tail);
        }
        var copy = Path.Combine(p.Logs, $"msrt-{Stamp}.log");
        File.WriteAllBytes(copy, tail);
        return Result(ExternalParsers.Decode(tail), r.TimedOut, copy);
    }

    /// <summary>MSRT writes "Return code:" last. Without it the run did not get that far, so "nothing found" would mean nothing.</summary>
    internal static EngineRun Result(string log, bool timedOut, string? copy)
    {
        var d = ExternalParsers.Msrt(log);
        if (timedOut) return new("MSRT", EngineStatus.TimedOut, d, copy, "MSRT zaman aşımına uğradı");
        return log.Contains("Return code:", StringComparison.Ordinal) ? new("MSRT", EngineStatus.Ok, d, copy, null)
            : new("MSRT", EngineStatus.Failed, d, copy, "MSRT taramayı bitirdiğini loga yazmadı; sonuç eksik");
    }
}

/// <summary>AdwCleaner: /scan only reports; cleaning would need /clean.</summary>
sealed class AdwCleanerScanner : ExternalScannerBase
{
    public override string Name => "AdwCleaner";
    protected override string Pattern => "adwcleaner*.exe";
    protected override string Vendor => "Malwarebytes";
    const string LogDir = @"C:\AdwCleaner\Logs";

    protected override async Task<EngineRun> RunCoreAsync(AppPaths p, string exe, ScanKind kind, CancellationToken ct)
    {
        var started = DateTime.Now.AddSeconds(-2);
        var r = await ProcessRunner.RunAsync(exe, ["/eula", "/scan", "/noreboot"], TimeSpan.FromHours(1), ct);
        var log = Directory.Exists(LogDir)
            ? new DirectoryInfo(LogDir).GetFiles("AdwCleaner*S*.txt").Where(f => f.LastWriteTime >= started).OrderBy(f => f.LastWriteTime).LastOrDefault()
            : null;
        if (log is null) return new(Name, r.TimedOut ? EngineStatus.TimedOut : EngineStatus.Failed, [], null, "AdwCleaner logu bulunamadı");
        var copy = Path.Combine(p.Logs, $"adwcleaner-{Stamp}.txt");
        File.Copy(log.FullName, copy, true);
        return new(Name, r.TimedOut ? EngineStatus.TimedOut : EngineStatus.Ok, ExternalParsers.AdwCleaner(ExternalParsers.ReadLog(copy)), copy, null);
    }
}

/// <summary>HitmanPro: /scan without /clean only reports.</summary>
sealed class HitmanProScanner : ExternalScannerBase
{
    public override string Name => "HitmanPro";
    protected override string Pattern => "HitmanPro*.exe";
    protected override string Vendor => "Sophos";

    protected override async Task<EngineRun> RunCoreAsync(AppPaths p, string exe, ScanKind kind, CancellationToken ct)
    {
        var log = Path.Combine(p.Logs, $"hitmanpro-{Stamp}.txt");
        var r = await ProcessRunner.RunAsync(exe, ["/scan", "/noinstall", "/quiet", $"/log={log}"], TimeSpan.FromHours(2), ct);
        if (!File.Exists(log)) return new(Name, r.TimedOut ? EngineStatus.TimedOut : EngineStatus.Failed, [], null, $"HitmanPro logu oluşmadı (çıkış kodu {r.ExitCode})");
        return new(Name, r.TimedOut ? EngineStatus.TimedOut : EngineStatus.Ok, ExternalParsers.HitmanPro(ExternalParsers.ReadLog(log)), log, null);
    }
}

/// <summary>
/// KVRT's -silent mode neutralizes threats by itself, which spec S4 forbids, so KVRT runs with its own window:
/// the user starts the scan and decides each action there. Its report folder is linked in our report.
/// </summary>
sealed class KvrtScanner : ExternalScannerBase
{
    public override string Name => "KVRT";
    protected override string Pattern => "KVRT*.exe";
    protected override string Vendor => "Kaspersky";

    protected override async Task<EngineRun> RunCoreAsync(AppPaths p, string exe, ScanKind kind, CancellationToken ct)
    {
        var dir = Path.Combine(p.Data, "kvrt");
        Directory.CreateDirectory(dir);
        string[] args = kind == ScanKind.Full ? ["-accepteula", "-allvolumes", "-d", dir] : ["-accepteula", "-d", dir];
        var r = await ProcessRunner.RunAsync(exe, args, TimeSpan.FromHours(4), ct, workDir: p.Engines);
        return new(Name, r.TimedOut ? EngineStatus.TimedOut : EngineStatus.Ok, [], Path.Combine(dir, "Reports"),
            "KVRT kendi penceresinde çalıştı; bulguları ve yapılan işlemler KVRT raporundadır");
    }
}
