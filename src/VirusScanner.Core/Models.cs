namespace VirusScanner.Core;

public enum Verdict { Clean, Suspicious, Malicious }
/// <summary>Flash: running programs, startup items and the files that changed since the last Flash or Full scan.</summary>
public enum ScanKind { Quick, Full, Custom, File, Network, Flash }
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
    /// <summary>The unnamed value of a registry key has an empty <see cref="Name"/>.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string DisplayName => Name.Length == 0 ? "(Varsayılan)" : Name;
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

/// <param name="HitLimit">True when the engine gave up at a limit (time, size), so scanning again with the same limit gives the same result.</param>
public sealed record IncompleteScan(string Path, string Reason, bool HitLimit);

public interface IFileEngine
{
    string Name { get; }
    /// <summary>True for slow engines: a file they already scanned is not sent to them again for <see cref="Scanning.CleanCache.MaxAge"/>.</summary>
    bool RemembersClean => false;
    /// <param name="onIncomplete">Called for each file that was not scanned completely, so it is never reported as clean. Reasons are Turkish.</param>
    Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct, Action<IncompleteScan>? onIncomplete = null);
}

public interface IVtLookup
{
    /// <summary>True when the answer is already stored, so asking costs no request and no waiting.</summary>
    bool IsKnown(string sha256) => false;
    Task<VtResult> LookupAsync(string sha256, CancellationToken ct);
}

public interface ISystemScanner
{
    string Name { get; }
    bool IsAvailable(AppPaths p);
    Task<EngineRun> RunAsync(AppPaths p, ScanKind kind, CancellationToken ct);
}
