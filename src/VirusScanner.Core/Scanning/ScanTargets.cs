using System.IO.Enumeration;

namespace VirusScanner.Core.Scanning;

public static class ScanTargets
{
    public static readonly IReadOnlySet<string> ExecExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".sys", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".lnk", ".hta", ".msi", ".jar", ".com", ".cpl",
    };

    static readonly EnumerationOptions Opts = new()
    {
        IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint,
    };

    /// <summary>Lazily yields unique files for a profile. <paramref name="skipDir"/> (the quarantine) is never entered.</summary>
    /// <param name="forCounting">Dedupe by 32-bit hash instead of full path: ~16 MB instead of hundreds of MB on a full scan.
    /// shortcut: a hash collision drops a file (~100 per million), fine for a progress total, never for the scan itself.</param>
    /// <param name="onUnlisted">Called with a Turkish message for each folder that could not be listed; the rest is still yielded.</param>
    public static IEnumerable<string> Enumerate(ScanKind kind, string? customRoot, IEnumerable<string> extraFiles,
        IEnumerable<string> extraDirs, string skipDir, bool forCounting = false,
        Action<string>? onUnlisted = null, Func<string, IEnumerable<(string Path, bool IsDir)>>? list = null)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenHash = new HashSet<int>();
        var skip = Path.GetFullPath(skipDir).TrimEnd('\\') + "\\";
        bool Take(string f) => !f.StartsWith(skip, StringComparison.OrdinalIgnoreCase)
                               && (forCounting ? seenHash.Add(f.GetHashCode(StringComparison.OrdinalIgnoreCase)) : seen.Add(f));

        foreach (var f in extraFiles)
        {
            string full;
            try { full = Path.GetFullPath(f); } catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException) { continue; }
            if (File.Exists(full) && Take(full)) yield return full;
        }

        IEnumerable<(string Dir, bool ExecOnly)> roots = kind switch
        {
            ScanKind.Full => FixedDrives().Select(d => (d, false)),
            ScanKind.Custom => customRoot is null ? [] : [(customRoot, false)],
            ScanKind.Quick => QuickRoots().Concat(extraDirs.Select(d => (d, false))),
            _ => [], // Flash: the changed files arrive as extraFiles
        };

        foreach (var (dir, execOnly) in roots)
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var f in FilesBelow(dir, list ?? List, onUnlisted))
            {
                if (execOnly && !ExecExtensions.Contains(Path.GetExtension(f))) continue;
                if (Take(f)) yield return f;
            }
        }
        if (kind == ScanKind.Custom && customRoot != null && File.Exists(customRoot) && Take(Path.GetFullPath(customRoot)))
            yield return Path.GetFullPath(customRoot);
    }

    static IEnumerable<(string Path, bool IsDir)> List(string dir) =>
        new FileSystemEnumerable<(string, bool)>(dir, (ref FileSystemEntry e) => (e.ToSpecifiedFullPath(), e.IsDirectory), Opts);

    /// <summary>Folder by folder: with RecurseSubdirectories one damaged folder would end the whole listing.</summary>
    static IEnumerable<string> FilesBelow(string root, Func<string, IEnumerable<(string Path, bool IsDir)>> list, Action<string>? onUnlisted)
    {
        var dirs = new Queue<string>([root]);
        while (dirs.TryDequeue(out var dir))
        {
            IEnumerator<(string Path, bool IsDir)>? entries = null;
            try
            {
                while (true)
                {
                    try
                    {
                        entries ??= list(dir).GetEnumerator();
                        if (!entries.MoveNext()) break;
                    }
                    catch (DirectoryNotFoundException) { break; } // deleted since its parent was listed
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                    {
                        onUnlisted?.Invoke($"{dir}: klasör listelenemedi, içindekiler taranmadı ({e.Message})");
                        break;
                    }
                    if (entries.Current.IsDir) dirs.Enqueue(entries.Current.Path);
                    else yield return entries.Current.Path;
                }
            }
            finally { entries?.Dispose(); }
        }
    }

    public static IEnumerable<string> FixedDrives() =>
        DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.RootDirectory.FullName);

    /// <summary>
    /// Which changed files a Flash scan looks at: everything a Quick scan would, plus the rest of the drives. Windows and
    /// <paramref name="appRoot"/> (signatures, rules, reports) rewrite data files all day, so there only programs count, as in AppData.
    /// </summary>
    public static Func<string, bool> FlashFilter(IEnumerable<string> extraDirs, string appRoot)
    {
        static string Slash(string d) => Path.GetFullPath(d).TrimEnd('\\') + "\\";
        var roots = QuickRoots().ToList();
        var all = roots.Where(r => !r.ExecOnly).Select(r => r.Dir).Concat(extraDirs).Select(Slash).ToArray();
        var execOnly = roots.Where(r => r.ExecOnly).Select(r => r.Dir)
            .Append(Environment.GetFolderPath(Environment.SpecialFolder.Windows)).Append(appRoot).Select(Slash).ToArray();
        return f => ExecExtensions.Contains(Path.GetExtension(f))
                    || all.Any(d => f.StartsWith(d, StringComparison.OrdinalIgnoreCase))
                    || !execOnly.Any(d => f.StartsWith(d, StringComparison.OrdinalIgnoreCase));
    }

    static IEnumerable<(string Dir, bool ExecOnly)> QuickRoots()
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
