using Microsoft.Win32;

namespace VirusScanner.Core.SystemInfo;

/// <summary>Explorer right-click "VirusScanner ile tara" for files (analyze) and folders (custom scan), per user.</summary>
public static class ContextMenu
{
    const string FileKey = @"*\shell\VirusScanner", DirKey = @"Directory\shell\VirusScanner";

    static RegistryKey Root(RegistryKey? classesRoot) => classesRoot ?? Registry.CurrentUser.CreateSubKey(@"Software\Classes");

    public static void Enable(string exePath, RegistryKey? classesRoot = null)
    {
        var root = Root(classesRoot);
        foreach (var (key, arg) in new[] { (FileKey, "--analyze"), (DirKey, "--scan") })
        {
            using var k = root.CreateSubKey(key);
            k.SetValue("MUIVerb", "VirusScanner ile tara");
            k.SetValue("Icon", exePath);
            using var c = k.CreateSubKey("command");
            c.SetValue("", $"\"{exePath}\" {arg} \"%1\"");
        }
    }

    public static void Disable(RegistryKey? classesRoot = null)
    {
        var root = Root(classesRoot);
        root.DeleteSubKeyTree(FileKey, false);
        root.DeleteSubKeyTree(DirKey, false);
    }

    public static bool IsEnabled(RegistryKey? classesRoot = null)
    {
        using var k = Root(classesRoot).OpenSubKey(FileKey + @"\command");
        return k != null;
    }
}
