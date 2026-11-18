using System.Diagnostics;

namespace VirusScanner.Core.Engines;

public static class EngineLocator
{
    static string Local => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    // PATH is read from the registry as well: the app may have been started before the PATH was updated.
    static IEnumerable<string> PathDirs() =>
        new[]
        {
            Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.Process),
            Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.Machine),
            Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.User),
        }
        .Where(s => s != null)
        .SelectMany(s => s!.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        .Select(Environment.ExpandEnvironmentVariables)
        .Distinct(StringComparer.OrdinalIgnoreCase);

    public static string? OnPath(string exe) =>
        PathDirs().Select(d => { try { return Path.Combine(d, exe); } catch (ArgumentException) { return null; } })
                  .FirstOrDefault(p => p != null && File.Exists(p));

    public static string? ClamAvDir()
    {
        var onPath = OnPath("clamd.exe");
        if (onPath != null) return Path.GetDirectoryName(onPath);
        var programs = Path.Combine(Local, "Programs");
        if (!Directory.Exists(programs)) return null;
        return Directory.GetDirectories(programs, "clamav-*")
            .Where(d => File.Exists(Path.Combine(d, "clamd.exe")))
            .OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
    }

    public static string? YaraExe() => OnPath("yara64.exe") ?? FromWinGet("yara64.exe");
    public static string? YaracExe() => OnPath("yarac64.exe") ?? FromWinGet("yarac64.exe");

    static string? FromWinGet(string exe)
    {
        var pk = Path.Combine(Local, "Microsoft", "WinGet", "Packages");
        if (!Directory.Exists(pk)) return null;
        return Directory.GetDirectories(pk, "VirusTotal.YARA_*").Select(d => Path.Combine(d, exe)).FirstOrDefault(File.Exists);
    }

    public static string? Nmap()
    {
        var p = OnPath("nmap.exe");
        if (p != null) return p;
        foreach (var root in new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) })
        {
            var c = Path.Combine(root, "Nmap", "nmap.exe");
            if (File.Exists(c)) return c;
        }
        return null;
    }

    public static string? InEngines(AppPaths p, string searchPattern)
    {
        if (!Directory.Exists(p.Engines)) return null;
        return Directory.GetFiles(p.Engines, searchPattern)
            .OrderByDescending(VersionOf).ThenByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
    }

    public static Version VersionOf(string file)
    {
        var v = FileVersionInfo.GetVersionInfo(file);
        return new Version(v.FileMajorPart, v.FileMinorPart, v.FileBuildPart, v.FilePrivatePart);
    }
}
