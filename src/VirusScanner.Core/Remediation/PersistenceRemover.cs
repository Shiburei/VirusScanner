using System.Management;
using System.Text.Json;
using Microsoft.Win32;

namespace VirusScanner.Core.Remediation;

public sealed record RemovalRecord(Guid Id, PersistenceEntry Entry, string Action, string? Backup, DateTimeOffset At);

/// <summary>Least-destructive removal of autostart entries, each one undoable where Windows allows it.</summary>
public sealed class PersistenceRemover(AppPaths p)
{
    string Store => Path.Combine(p.Data, "removals.json");
    static readonly Dictionary<string, string> WinlogonDefaults = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Shell"] = "explorer.exe",
        ["Userinit"] = DefaultUserinit,
    };

    /// <summary>Windows may live on another drive; never hard-code C:\Windows here (a wrong Userinit blocks logon).</summary>
    public static string DefaultUserinit => Path.Combine(Environment.SystemDirectory, "userinit.exe") + ",";
    static string Sys(string exe) => Path.Combine(Environment.SystemDirectory, exe); // never resolve system tools via the app folder

    public IReadOnlyList<RemovalRecord> List() => JsonStore.Load(Store, () => new List<RemovalRecord>());

    /// <summary>What <see cref="Undo"/> can bring back, newest first. Files from the startup folder are restored from the quarantine list instead.</summary>
    public IReadOnlyList<RemovalRecord> Undoable() =>
        List().Where(r => r.Entry.Kind is not (PersistenceKind.Wmi or PersistenceKind.StartupFolder)).OrderByDescending(r => r.At).ToList();

    void Save(List<RemovalRecord> list) => JsonStore.Save(Store, list);

    public RemovalRecord Remove(PersistenceEntry e)
    {
        // Saved before anything is changed: without the record nothing can be undone.
        RemovalRecord Change(string action, string? backup, Action change)
        {
            var before = List().ToList();
            var rec = new RemovalRecord(Guid.NewGuid(), e, action, backup, DateTimeOffset.Now);
            Save([.. before, rec]);
            try { change(); }
            catch { Save(before); throw; }
            return rec;
        }

        switch (e.Kind)
        {
            case PersistenceKind.RunKey:
            case PersistenceKind.Ifeo:
            {
                var valueName = e.Kind == PersistenceKind.Ifeo ? "Debugger" : e.Name;
                using var k = OpenKey(e.Location, writable: true);
                var old = k.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                return Change("Kayıt defteri değeri silindi", JsonSerializer.Serialize(new RegBackup(valueName, old, k.GetValueKind(valueName))),
                    () => k.DeleteValue(valueName, throwOnMissingValue: false));
            }
            case PersistenceKind.Winlogon:
            {
                // Deleting Shell/Userinit would break logon: put the Windows default back instead.
                using var k = OpenKey(e.Location, writable: true);
                var old = k.GetValue(e.Name) as string;
                return Change("Windows varsayılanı geri yüklendi", JsonSerializer.Serialize(new RegBackup(e.Name, old, RegistryValueKind.String)),
                    () => k.SetValue(e.Name, WinlogonDefaults.GetValueOrDefault(e.Name, ""), RegistryValueKind.String));
            }
            case PersistenceKind.Service:
            {
                using var k = OpenKey(e.Location, writable: true);
                var rec = Change("Servis devre dışı bırakıldı ve durduruldu", k.GetValue("Start")?.ToString(), () => k.SetValue("Start", 4, RegistryValueKind.DWord));
                _ = ProcessRunner.RunAsync(Sys("sc.exe"), ["stop", e.Name], TimeSpan.FromSeconds(30), CancellationToken.None).GetAwaiter().GetResult();
                return rec;
            }
            case PersistenceKind.ScheduledTask:
                return Change("Zamanlanmış görev devre dışı bırakıldı", null, () =>
                {
                    var r = ProcessRunner.RunAsync(Sys("schtasks.exe"), ["/Change", "/TN", e.Name, "/Disable"], TimeSpan.FromSeconds(30), CancellationToken.None).GetAwaiter().GetResult();
                    if (r.ExitCode != 0) throw new InvalidOperationException("Görev devre dışı bırakılamadı: " + (r.StdErr + r.StdOut).Trim());
                });
            case PersistenceKind.StartupFolder:
            {
                var item = new Quarantine(p).Add(Path.Combine(e.Location, e.Name), "Başlangıç öğesi"); // the quarantine keeps its own record
                return Change("Başlangıç klasöründeki dosya karantinaya alındı", item.Id.ToString(), () => { });
            }
            case PersistenceKind.Wmi:
                return Change("WMI tüketicisi ve bağlantısı silindi (geri alınamaz)", RemoveWmiConsumer(e), () => { });
            default:
                return new RemovalRecord(Guid.NewGuid(), e, "Elle kaldırılmalı", null, DateTimeOffset.Now);
        }
    }

    public void Undo(Guid id)
    {
        var list = List().ToList();
        var rec = list.FirstOrDefault(r => r.Id == id) ?? throw new KeyNotFoundException("Kaldırma kaydı yok");
        var e = rec.Entry;
        switch (e.Kind)
        {
            case PersistenceKind.RunKey:
            case PersistenceKind.Ifeo:
            case PersistenceKind.Winlogon:
            {
                var b = JsonSerializer.Deserialize<RegBackup>(rec.Backup!)!;
                using var k = OpenKey(e.Location, writable: true);
                if (b.Value is null) k.DeleteValue(b.Name, false);
                else k.SetValue(b.Name, b.Value, b.Kind == RegistryValueKind.ExpandString ? RegistryValueKind.ExpandString : RegistryValueKind.String);
                break;
            }
            case PersistenceKind.Service:
            {
                using var k = OpenKey(e.Location, writable: true);
                k.SetValue("Start", int.Parse(rec.Backup ?? "2"), RegistryValueKind.DWord);
                break;
            }
            case PersistenceKind.ScheduledTask:
            {
                var r = ProcessRunner.RunAsync(Sys("schtasks.exe"), ["/Change", "/TN", e.Name, "/Enable"], TimeSpan.FromSeconds(30), CancellationToken.None).GetAwaiter().GetResult();
                if (r.ExitCode != 0) throw new InvalidOperationException("Görev yeniden etkinleştirilemedi: " + (r.StdErr + r.StdOut).Trim());
                break;
            }
            case PersistenceKind.StartupFolder:
                new Quarantine(p).Restore(Guid.Parse(rec.Backup!));
                break;
            default:
                throw new NotSupportedException("Bu kaldırma geri alınamaz.");
        }
        list.Remove(rec);
        Save(list);
    }

    sealed record RegBackup(string Name, string? Value, RegistryValueKind Kind);

    /// <summary>Location like "HKCU\Software\..." or "HKEY_LOCAL_MACHINE\SOFTWARE\...".</summary>
    static RegistryKey OpenKey(string location, bool writable)
    {
        var i = location.IndexOf('\\');
        var hive = location[..i].ToUpperInvariant();
        var sub = location[(i + 1)..];
        var root = hive switch
        {
            "HKLM" or "HKEY_LOCAL_MACHINE" => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64),
            "HKCU" or "HKEY_CURRENT_USER" => Registry.CurrentUser,
            _ => throw new ArgumentException("Bilinmeyen kayıt kökü: " + hive),
        };
        return root.OpenSubKey(sub, writable) ?? throw new KeyNotFoundException("Kayıt anahtarı yok: " + location);
    }

    static string RemoveWmiConsumer(PersistenceEntry e)
    {
        var cls = e.Location.Split('\\').Last();
        var removed = new List<string>();
        using (var s = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM __FilterToConsumerBinding"))
            foreach (ManagementObject b in s.Get())
                if ((b["Consumer"] as string ?? "").Contains($"{cls}.Name=\"{e.Name}\"", StringComparison.OrdinalIgnoreCase))
                {
                    removed.Add(b.Path.Path);
                    b.Delete();
                }
        using (var s = new ManagementObjectSearcher(@"root\subscription", $"SELECT * FROM {cls} WHERE Name='{e.Name.Replace("'", "\\'")}'"))
            foreach (ManagementObject c in s.Get())
            {
                removed.Add(c.Path.Path + " :: " + e.Command);
                c.Delete();
            }
        return JsonSerializer.Serialize(removed);
    }
}
