namespace VirusScanner.Core.Persistence;

/// <summary>Turns an autostart command line into the file that actually runs.</summary>
public static class CommandLineParser
{
    static string Win => Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    static readonly string[] ExeLike = [".exe", ".dll", ".sys", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".cpl", ".ocx"];

    public static string? ResolveImage(string command)
    {
        var c = Environment.ExpandEnvironmentVariables(command ?? "").Trim();
        if (c.Length == 0) return null;
        c = NormalizeNt(c);

        string image, rest;
        if (c.StartsWith('"'))
        {
            var end = c.IndexOf('"', 1);
            image = end > 0 ? c[1..end] : c.Trim('"');
            rest = end > 0 ? c[(end + 1)..].Trim() : "";
        }
        else (image, rest) = SplitUnquoted(c);

        image = Qualify(image);
        var name = Path.GetFileName(image).ToLowerInvariant();
        if (name is "rundll32.exe" && rest.Length > 0)
        {
            var dll = rest.StartsWith('"') ? rest[1..Math.Max(1, rest.IndexOf('"', 1))] : rest.Split(',', ' ')[0];
            return Qualify(dll);
        }
        if (name is "regsvr32.exe" && rest.Length > 0)
        {
            var arg = rest.Split(' ', StringSplitOptions.RemoveEmptyEntries).LastOrDefault(a => !a.StartsWith('/') && !a.StartsWith('-'));
            if (arg != null) return Qualify(arg.Trim('"'));
        }
        return image;
    }

    static string NormalizeNt(string c)
    {
        if (c.StartsWith(@"\??\")) c = c[4..];
        if (c.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) c = Path.Combine(Win, c[@"\SystemRoot\".Length..]);
        else if (c.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || c.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase)) c = Path.Combine(Win, c);
        return c;
    }

    /// <summary>Unquoted paths with spaces: the shortest prefix that is an existing file or ends in an executable extension.</summary>
    static (string Image, string Args) SplitUnquoted(string c)
    {
        var parts = c.Split(' ');
        for (int i = 1; i <= parts.Length; i++)
        {
            var cand = string.Join(' ', parts[..i]);
            if (File.Exists(cand) || ExeLike.Any(e => cand.EndsWith(e, StringComparison.OrdinalIgnoreCase)))
                return (cand, string.Join(' ', parts[i..]).Trim());
        }
        return (parts[0], string.Join(' ', parts[1..]).Trim());
    }

    static string Qualify(string p)
    {
        p = NormalizeNt(p.Trim().Trim('"'));
        if (p.Length == 0) return p;
        if (Path.IsPathRooted(p)) return p;
        foreach (var dir in new[] { Path.Combine(Win, "System32"), Path.Combine(Win, "SysWOW64"), Win })
        {
            var full = Path.Combine(dir, p);
            if (File.Exists(full)) return full;
            if (!Path.HasExtension(p) && File.Exists(full + ".exe")) return full + ".exe";
        }
        return p;
    }
}
