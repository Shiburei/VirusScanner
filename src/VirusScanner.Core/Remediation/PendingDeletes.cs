using System.Security;
using Microsoft.Win32;

namespace VirusScanner.Core.Remediation;

/// <summary>
/// The files Windows deletes at the next restart. MoveFileEx can only add to this list, so taking one off means editing the list itself.
/// It is one value of pairs: @"\??\C:\old" (newer Windows versions put "*1" in front), then the new name, or "" to delete.
/// </summary>
public sealed class PendingDeletes(RegistryKey? hive = null, string key = @"SYSTEM\CurrentControlSet\Control\Session Manager")
{
    const string Value = "PendingFileRenameOperations", NtPrefix = @"\??\";

    RegistryKey? Open(bool writable) => (hive ?? Registry.LocalMachine).OpenSubKey(key, writable);

    static bool Deletes(string[] pair, string path) => pair is [var from, ""]
        && from.IndexOf(NtPrefix, StringComparison.Ordinal) is >= 0 and var i && from[(i + NtPrefix.Length)..].Equals(path, StringComparison.OrdinalIgnoreCase);

    public bool Contains(string path)
    {
        using var k = Open(writable: false);
        return k?.GetValue(Value) is string[] all && all.Chunk(2).Any(pair => Deletes(pair, path));
    }

    /// <summary>Other entries stay as they are, in the same order.</summary>
    public void Cancel(string path)
    {
        try
        {
            using var k = Open(writable: true);
            if (k?.GetValue(Value) is not string[] all) return;
            if (all.Length % 2 != 0) throw new IOException("Windows'un yeniden başlatmada silinecekler listesi okunamadı; listeye dokunulmadı.");
            var rest = all.Chunk(2).Where(pair => !Deletes(pair, path)).SelectMany(pair => pair).ToArray();
            if (rest.Length == all.Length) return;
            if (rest.Length == 0) k.DeleteValue(Value);
            else k.SetValue(Value, rest, RegistryValueKind.MultiString);
        }
        catch (SecurityException e) { throw new UnauthorizedAccessException(e.Message, e); } // what callers expect from a file operation
    }
}
