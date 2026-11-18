using System.Management;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Win32;
using VirusScanner.Core.Analysis;

namespace VirusScanner.Core.Persistence;

/// <summary>Autoruns-style inventory of things that start automatically (spec S12).</summary>
public sealed class PersistenceCollector(
    RegistryKey? hklmOverride = null,
    RegistryKey? hkcuOverride = null,
    string? tasksDirOverride = null,
    bool includeWmi = true,
    bool includeBrowsers = true,
    bool includeStartupFolders = true,
    bool checkSignatures = true)
{
    RegistryKey Hklm => hklmOverride ?? RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
    RegistryKey Hkcu => hkcuOverride ?? Registry.CurrentUser;
    string HklmName => hklmOverride is null ? "HKLM" : hklmOverride.Name;
    string HkcuName => hkcuOverride is null ? "HKCU" : hkcuOverride.Name;

    public IReadOnlyList<PersistenceEntry> Collect()
    {
        var list = new List<PersistenceEntry>();
        void Safe(Action a)
        {
            try { a(); }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException or ManagementException or System.Runtime.InteropServices.COMException) { }
        }
        Safe(() => RunKeys(list));
        Safe(() => Winlogon(list));
        Safe(() => Ifeo(list));
        Safe(() => Services(list));
        Safe(() => Tasks(list));
        if (includeStartupFolders) Safe(() => StartupFolders(list));
        if (includeWmi) Safe(() => Wmi(list));
        if (includeBrowsers) Safe(() => Browsers(list));

        if (!checkSignatures) return list;
        var cache = new Dictionary<string, SignatureInfo>(StringComparer.OrdinalIgnoreCase);
        return list.Select(e =>
        {
            if (e.ImagePath is null || !File.Exists(e.ImagePath)) return e;
            if (!cache.TryGetValue(e.ImagePath, out var s)) cache[e.ImagePath] = s = SignatureChecker.Check(e.ImagePath, onlineRevocation: false);
            return e with { Signature = s };
        }).ToList();
    }

    static PersistenceEntry Entry(PersistenceKind k, string location, string name, string command) =>
        new(k, location, name, command, CommandLineParser.ResolveImage(command), null);

    void RunKeys(List<PersistenceEntry> list)
    {
        var keys = new[]
        {
            (Hklm, HklmName, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (Hklm, HklmName, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (Hklm, HklmName, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
            (Hklm, HklmName, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
            (Hkcu, HkcuName, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (Hkcu, HkcuName, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        };
        foreach (var (hive, hiveName, sub) in keys)
        {
            using var k = hive.OpenSubKey(sub);
            if (k is null) continue;
            foreach (var v in k.GetValueNames())
                if (k.GetValue(v) is string cmd && cmd.Length > 0)
                    list.Add(Entry(PersistenceKind.RunKey, $@"{hiveName}\{sub}", v.Length == 0 ? "(Varsayılan)" : v, cmd));
        }
    }

    void Winlogon(List<PersistenceEntry> list)
    {
        const string sub = @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
        using var k = Hklm.OpenSubKey(sub);
        if (k is null) return;
        if (k.GetValue("Shell") is string shell && !shell.Trim().Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
            list.Add(Entry(PersistenceKind.Winlogon, $@"{HklmName}\{sub}", "Shell", shell));
        if (k.GetValue("Userinit") is string ui && !ui.Trim().TrimEnd(',').Equals(Path.Combine(Environment.SystemDirectory, "userinit.exe"), StringComparison.OrdinalIgnoreCase))
            list.Add(Entry(PersistenceKind.Winlogon, $@"{HklmName}\{sub}", "Userinit", ui));
    }

    void Ifeo(List<PersistenceEntry> list)
    {
        const string sub = @"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        using var k = Hklm.OpenSubKey(sub);
        if (k is null) return;
        foreach (var name in k.GetSubKeyNames())
        {
            using var s = k.OpenSubKey(name);
            if (s?.GetValue("Debugger") is string dbg && dbg.Length > 0)
                list.Add(Entry(PersistenceKind.Ifeo, $@"{HklmName}\{sub}\{name}", name, dbg));
        }
    }

    void Services(List<PersistenceEntry> list)
    {
        const string sub = @"SYSTEM\CurrentControlSet\Services";
        using var k = Hklm.OpenSubKey(sub);
        if (k is null) return;
        foreach (var name in k.GetSubKeyNames())
        {
            using var s = k.OpenSubKey(name);
            if (s?.GetValue("ImagePath") is not string img || s.GetValue("Start") is not int start || start > 2) continue;
            var e = Entry(PersistenceKind.Service, $@"{HklmName}\{sub}\{name}", name, img);
            // svchost-hosted services: the code that runs is the ServiceDll
            if (e.ImagePath?.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase) == true)
            {
                using var par = s.OpenSubKey("Parameters");
                if (par?.GetValue("ServiceDll") is string dll) e = e with { ImagePath = CommandLineParser.ResolveImage(dll) };
            }
            list.Add(e);
        }
    }

    void Tasks(List<PersistenceEntry> list)
    {
        var dir = tasksDirOverride ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Tasks");
        if (!Directory.Exists(dir)) return;
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        foreach (var f in Directory.EnumerateFiles(dir, "*", new System.IO.EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
        {
            XDocument doc;
            try { doc = XDocument.Parse(File.ReadAllText(f)); } // ReadAllText honours the BOM; Parse ignores the declared encoding
            catch (Exception e) when (e is System.Xml.XmlException or IOException or UnauthorizedAccessException) { continue; }
            if (doc.Root?.Element(ns + "Settings")?.Element(ns + "Enabled")?.Value == "false") continue;
            var name = "\\" + Path.GetRelativePath(dir, f);
            foreach (var exec in doc.Descendants(ns + "Exec"))
            {
                var cmd = exec.Element(ns + "Command")?.Value?.Trim();
                if (string.IsNullOrEmpty(cmd)) continue;
                var args = exec.Element(ns + "Arguments")?.Value?.Trim();
                var image = CommandLineParser.ResolveImage(cmd.Contains(' ') && !cmd.StartsWith('"') && File.Exists(Environment.ExpandEnvironmentVariables(cmd)) ? $"\"{cmd}\"" : cmd);
                var full = string.IsNullOrEmpty(args) ? cmd : $"{cmd} {args}";
                if (Path.GetFileName(image ?? "").Equals("rundll32.exe", StringComparison.OrdinalIgnoreCase)) image = CommandLineParser.ResolveImage(full);
                list.Add(new PersistenceEntry(PersistenceKind.ScheduledTask, f, name, full, image, null));
            }
        }
    }

    static void StartupFolders(List<PersistenceEntry> list)
    {
        var dirs = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
        };
        foreach (var d in dirs.Where(Directory.Exists))
            foreach (var f in Directory.EnumerateFiles(d))
            {
                if (Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                var cmd = $"\"{f}\"";
                if (f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && ShortcutTarget(f) is { } target) cmd = target;
                list.Add(Entry(PersistenceKind.StartupFolder, d, Path.GetFileName(f), cmd));
            }
    }

    static string? ShortcutTarget(string lnk)
    {
        var type = Type.GetTypeFromProgID("WScript.Shell");
        if (type is null) return null;
        dynamic shell = Activator.CreateInstance(type)!;
        try
        {
            dynamic sc = shell.CreateShortcut(lnk);
            string target = sc.TargetPath;
            string args = sc.Arguments;
            if (string.IsNullOrEmpty(target)) return null;
            return string.IsNullOrEmpty(args) ? target : $"\"{target}\" {args}";
        }
        finally { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell); }
    }

    static void Wmi(List<PersistenceEntry> list)
    {
        using (var s = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM CommandLineEventConsumer"))
            foreach (ManagementObject o in s.Get())
            {
                var cmd = o["CommandLineTemplate"] as string ?? o["ExecutablePath"] as string ?? "";
                list.Add(Entry(PersistenceKind.Wmi, @"root\subscription\CommandLineEventConsumer", o["Name"] as string ?? "?", cmd));
            }
        using (var s = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM ActiveScriptEventConsumer"))
            foreach (ManagementObject o in s.Get())
            {
                var file = o["ScriptFileName"] as string;
                var text = o["ScriptText"] as string;
                list.Add(new PersistenceEntry(PersistenceKind.Wmi, @"root\subscription\ActiveScriptEventConsumer", o["Name"] as string ?? "?",
                    file ?? (text is null ? "" : text[..Math.Min(text.Length, 300)]), file, null));
            }
    }

    static string Local => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    static readonly string[] ChromiumRoots = [@"Google\Chrome\User Data", @"Microsoft\Edge\User Data", @"BraveSoftware\Brave-Browser\User Data"];

    public static IReadOnlyList<string> BrowserExtensionDirs()
    {
        var dirs = new List<string>();
        foreach (var r in ChromiumRoots.Select(r => Path.Combine(Local, r)).Where(Directory.Exists))
            foreach (var profile in SafeDirs(r))
            {
                var ext = Path.Combine(profile, "Extensions");
                if (Directory.Exists(ext)) dirs.Add(ext);
            }
        var ff = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Mozilla\Firefox\Profiles");
        foreach (var profile in SafeDirs(ff))
        {
            var ext = Path.Combine(profile, "extensions");
            if (Directory.Exists(ext)) dirs.Add(ext);
        }
        return dirs;
    }

    static IEnumerable<string> SafeDirs(string d)
    {
        try { return Directory.Exists(d) ? Directory.GetDirectories(d) : []; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; }
    }

    static void Browsers(List<PersistenceEntry> list)
    {
        foreach (var root in ChromiumRoots.Select(r => Path.Combine(Local, r)).Where(Directory.Exists))
        {
            var browser = root.Split('\\')[^2];
            foreach (var profile in SafeDirs(root))
                foreach (var ext in SafeDirs(Path.Combine(profile, "Extensions")))
                {
                    var ver = SafeDirs(ext).OrderByDescending(x => x).FirstOrDefault();
                    if (ver is null) continue;
                    var name = Path.GetFileName(ext);
                    try
                    {
                        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(ver, "manifest.json")));
                        if (doc.RootElement.TryGetProperty("name", out var n) && n.GetString() is { } s && !s.StartsWith("__MSG_")) name = $"{s} ({Path.GetFileName(ext)})";
                    }
                    catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { }
                    list.Add(new PersistenceEntry(PersistenceKind.BrowserExtension, $"{browser} · {Path.GetFileName(profile)}", name, ver, null, null));
                }
        }

        var ff = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Mozilla\Firefox\Profiles");
        foreach (var profile in SafeDirs(ff))
        {
            var json = Path.Combine(profile, "extensions.json");
            if (!File.Exists(json)) continue;
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(json));
                foreach (var a in doc.RootElement.GetProperty("addons").EnumerateArray())
                {
                    var loc = a.TryGetProperty("location", out var l) ? l.GetString() : null;
                    if (loc is "app-builtin" or "app-system-defaults") continue;
                    var name = a.TryGetProperty("defaultLocale", out var dl) && dl.TryGetProperty("name", out var n) ? n.GetString() : a.GetProperty("id").GetString();
                    var path = a.TryGetProperty("path", out var pth) ? pth.GetString() ?? "" : "";
                    list.Add(new PersistenceEntry(PersistenceKind.BrowserExtension, $"Firefox · {Path.GetFileName(profile)}", name ?? "?", path, null, null));
                }
            }
            catch (Exception e) when (e is IOException or JsonException or KeyNotFoundException or InvalidOperationException) { }
        }
    }
}
