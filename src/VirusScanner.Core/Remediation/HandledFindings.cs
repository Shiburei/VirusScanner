using VirusScanner.Core.Scanning;

namespace VirusScanner.Core.Remediation;

/// <summary>Findings the user already dealt with: quarantined, marked as a false positive or excluded, or the file is gone.</summary>
public static class HandledFindings
{
    /// <summary>Reads the exclusions and the quarantine once, so ask for a new check after either has changed.</summary>
    public static Func<TargetResult, bool> Check(AppPaths p)
    {
        var exclusions = new Exclusions(p);
        // A file that was in use stays on the disk until the next restart, so "gone" alone does not cover the quarantine.
        var quarantined = new Quarantine(p).List().ToLookup(i => i.OriginalPath, i => i.Sha256, StringComparer.OrdinalIgnoreCase);
        return f => f.Sha256 != null && exclusions.IsExcludedHash(f.Sha256)
            || quarantined[f.Path].Any(sha => f.Sha256 is null || sha.Equals(f.Sha256, StringComparison.OrdinalIgnoreCase))
            // Some scanners report a registry key, no path, or a file inside an archive ("a.zip->b.exe"); only a real file can be seen to be gone.
            || Path.IsPathFullyQualified(f.Path) && !f.Path.Contains('>')
                && (!File.Exists(f.Path) && !Directory.Exists(f.Path) || exclusions.IsExcludedPath(f.Path));
    }
}
