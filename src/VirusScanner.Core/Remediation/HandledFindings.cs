using VirusScanner.Core.Scanning;

namespace VirusScanner.Core.Remediation;

/// <summary>Findings the user already dealt with: quarantined, marked as a false positive or excluded, or the file is gone.</summary>
public static class HandledFindings
{
    /// <summary>Reads the exclusions and the quarantine once, so ask for a new check after either has changed.</summary>
    public static Func<TargetResult, bool> Check(AppPaths p, PendingDeletes? pendingDeletes = null)
    {
        var exclusions = new Exclusions(p);
        var pending = pendingDeletes ?? new();
        var quarantined = new Quarantine(p).List().ToLookup(i => i.OriginalPath, i => i.Sha256, StringComparer.OrdinalIgnoreCase);
        return f => f.Sha256 != null && exclusions.IsExcludedHash(f.Sha256)
            || quarantined[f.Path].Any(sha => (f.Sha256 is null || sha.Equals(f.Sha256, StringComparison.OrdinalIgnoreCase)) && !CameBack(f.Path, sha))
            // Some scanners report a registry key, no path, or a file inside an archive ("a.zip->b.exe"); only a real file can be seen to be gone.
            || Path.IsPathFullyQualified(f.Path) && !f.Path.Contains('>')
                && (!File.Exists(f.Path) && !Directory.Exists(f.Path) && !IsDisconnected(f) || exclusions.IsExcludedPath(f.Path));

        // A file that was in use stays on the disk until the next restart; any other one with this content was put there again.
        bool CameBack(string path, string sha)
        {
            if (!File.Exists(path) || pending.Contains(path)) return false;
            try { return Analysis.FileFacts.Sha256Of(path).Equals(sha, StringComparison.OrdinalIgnoreCase); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return true; }
        }
    }

    /// <summary>True when the finding is a file on a drive that is not there now, which says nothing about the file.</summary>
    public static bool IsDisconnected(TargetResult f) => Path.IsPathFullyQualified(f.Path) && !Directory.Exists(Path.GetPathRoot(f.Path));
}
