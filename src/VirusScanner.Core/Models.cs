namespace VirusScanner.Core;

public enum Verdict { Clean, Suspicious, Malicious }
public enum ScanKind { Quick, Full, Custom, File, Network }
public enum EngineStatus { Ok, Skipped, Failed, TimedOut }
public enum SignatureStatus { Valid, Unsigned, Invalid, Revoked }

/// <summary>IsDefinitive: true for AV engines (ClamAV, MSRT, ...), false for YARA.</summary>
public sealed record Detection(string Engine, string Target, string ThreatName, bool IsDefinitive);
public sealed record HeuristicHit(string Code, int Points, string Description);
public sealed record SignatureInfo(SignatureStatus Status, string? Signer, string? Thumbprint, bool CatalogSigned);

public sealed record VtEngineResult(string Engine, string Category, string? Result);
public enum VtStatus { Found, NotFound, Unavailable, Disabled }
public sealed record VtResult(VtStatus Status, int Malicious, int Suspicious, int Total,
    IReadOnlyList<VtEngineResult> Engines, string? Permalink, string? Error)
{
    public static VtResult Unavailable(string error) => new(VtStatus.Unavailable, 0, 0, 0, [], null, error);
    public static VtResult NotFoundFor(string sha256) => new(VtStatus.NotFound, 0, 0, 0, [], VtPermalink(sha256), null);
    public static string VtPermalink(string sha256) => $"https://www.virustotal.com/gui/file/{sha256}";
}

public sealed record EngineRun(string Engine, EngineStatus Status, IReadOnlyList<Detection> Detections, string? LogPath, string? Error);

public sealed record TargetResult(string Path, string? Sha256, Verdict Verdict, IReadOnlyList<string> Reasons,
    IReadOnlyList<Detection> Detections, IReadOnlyList<HeuristicHit> Heuristics, VtResult? Vt);

public enum PersistenceKind { RunKey, Service, ScheduledTask, StartupFolder, Wmi, Winlogon, Ifeo, BrowserExtension }
public sealed record PersistenceEntry(PersistenceKind Kind, string Location, string Name, string Command,
    string? ImagePath, SignatureInfo? Signature)
{
    public string Key => $"{Kind}|{Location}|{Name}";
}

public enum FindingSeverity { Info, Warning, Danger }
public sealed record NetworkFinding(string Category, FindingSeverity Severity, string Title, string Detail);

public sealed record ScanStats(int FilesScanned, int FilesSkipped, int CleanCount);

public sealed record ScanReport(Guid Id, ScanKind Kind, DateTimeOffset StartedAt, DateTimeOffset FinishedAt,
    IReadOnlyList<TargetResult> Results,
    IReadOnlyList<EngineRun> EngineRuns,
    IReadOnlyList<PersistenceEntry> Persistence,
    IReadOnlyList<NetworkFinding> Network,
    IReadOnlyList<string> Unreadable,
    ScanStats Stats,
    Analysis.FileReport? File = null,
    bool Cancelled = false);

public interface IFileEngine
{
    string Name { get; }
    Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct);
}

public interface IVtLookup
{
    Task<VtResult> LookupAsync(string sha256, CancellationToken ct);
}

public interface ISystemScanner
{
    string Name { get; }
    bool IsAvailable(AppPaths p);
    Task<EngineRun> RunAsync(AppPaths p, ScanKind kind, CancellationToken ct);
}
