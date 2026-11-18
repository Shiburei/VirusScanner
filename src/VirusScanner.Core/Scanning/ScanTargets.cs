namespace VirusScanner.Core.Scanning;

public static class ScanTargets
{
    public static readonly IReadOnlySet<string> ExecExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".sys", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".lnk", ".hta", ".msi", ".jar", ".com", ".cpl",
    };

    static readonly EnumerationOptions Opts = new()
    {
        RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint,
    };

    /// <summary>Lazily yields unique files for a profile. <paramref name="skipDir"/> (the quarantine) is never entered.</summary>
    public static IEnumerable<string> Enumerate(ScanKind kind, string? customRoot, IEnumerable<string> extraFiles,
        IEnumerable<string> extraDirs, string skipDir)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var skip = Path.GetFullPath(skipDir).TrimEnd('\\') + "\\";
        bool Take(string f) => !f.StartsWith(skip, StringComparison.OrdinalIgnoreCase) && seen.Add(f);

        foreach (var f in extraFiles)
        {
            string full;
            try { full = Path.GetFullPath(f); } catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException) { continue; }
            if (File.Exists(full) && Take(full)) yield return full;
        }

        IEnumerable<(string Dir, bool ExecOnly)> roots = kind switch
        {
            ScanKind.Full => DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => (d.RootDirectory.FullName, false)),
            ScanKind.Custom => customRoot is null ? [] : [(customRoot, false)],
            ScanKind.Quick => QuickRoots().Concat(extraDirs.Select(d => (d, false))),
            _ => [],
        };

        foreach (var (dir, execOnly) in roots)
        {
            if (!Directory.Exists(dir)) continue;
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(dir, "*", Opts); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            foreach (var f in files)
            {
                if (execOnly && !ExecExtensions.Contains(Path.GetExtension(f))) continue;
                if (Take(f)) yield return f;
            }
        }
        if (kind == ScanKind.Custom && customRoot != null && File.Exists(customRoot) && Take(Path.GetFullPath(customRoot)))
            yield return Path.GetFullPath(customRoot);
    }

    static IEnumerable<(string, bool)> QuickRoots()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        yield return (Path.GetTempPath(), false);
        yield return (@"C:\Windows\Temp", false);
        yield return (Path.Combine(profile, "Downloads"), false); // shortcut: assumes Downloads was not relocated
        yield return (Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), true);
        yield return (Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), true);
        yield return (Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), true);
    }
}
