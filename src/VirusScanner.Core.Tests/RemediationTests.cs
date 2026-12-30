using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using VirusScanner.Core.Remediation;

namespace VirusScanner.Core.Tests;

public class QuarantineTests
{
    static (TempDir, Quarantine) Make()
    {
        var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        p.EnsureCreated();
        return (t, new Quarantine(p));
    }

    [Fact]
    public void Add_Encrypts_DeletesOriginal_HashVerified()
    {
        var (t, q) = Make();
        using var _ = t;
        var f = TestUtil.WriteEicar(t.File("scan"));
        var item = q.Add(f, "Eicar-Test-Signature");
        Assert.False(File.Exists(f));
        Assert.Equal("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", item.Sha256);
        var blob = File.ReadAllBytes(Path.Combine(t.File("app"), "quarantine", item.Id + ".qbin"));
        Assert.DoesNotContain("EICAR", Encoding.ASCII.GetString(blob));
        Assert.Single(q.List());
    }

    [Fact]
    public void Restore_RestoresBytesAndAcl()
    {
        var (t, q) = Make();
        using var _ = t;
        var f = TestUtil.WriteEicar(t.File("scan"));
        var world = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var fi = new FileInfo(f);
        var sec = fi.GetAccessControl();
        sec.AddAccessRule(new FileSystemAccessRule(world, FileSystemRights.Read, AccessControlType.Allow));
        fi.SetAccessControl(sec);

        var item = q.Add(f, "x");
        var restored = q.Restore(item.Id);
        Assert.Equal(f, restored);
        Assert.Equal(TestUtil.EicarText, File.ReadAllText(restored));
        var rules = new FileInfo(restored).GetAccessControl().GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();
        Assert.Contains(rules, r => r.IdentityReference.Equals(world) && r.FileSystemRights.HasFlag(FileSystemRights.Read));
        Assert.Empty(q.List());
    }

    [Fact]
    public void Restore_WhenTargetExists_UsesSuffix()
    {
        var (t, q) = Make();
        using var _ = t;
        var f = TestUtil.WriteEicar(t.File("scan"), "a.com");
        var item = q.Add(f, "x");
        File.WriteAllText(f, "yeni dosya");
        var restored = q.Restore(item.Id);
        Assert.Equal(Path.Combine(t.File("scan"), "a (geri yüklendi).com"), restored);
        Assert.Equal("yeni dosya", File.ReadAllText(f));
    }

    [Fact]
    public void Delete_RemovesItem()
    {
        var (t, q) = Make();
        using var _ = t;
        var item = q.Add(TestUtil.WriteEicar(t.File("scan")), "x");
        q.Delete(item.Id);
        Assert.Empty(q.List());
        Assert.Empty(Directory.GetFiles(Path.Combine(t.File("app"), "quarantine")));
    }

    [Fact]
    public void Add_WritesTheRecord_BeforeTheOriginalIsDeleted()
    {
        var (t, q) = Make();
        using var _ = t;
        var f = Path.Combine(Directory.CreateDirectory(t.File("scan")).FullName, "a.txt");
        File.WriteAllText(f, "x");
        var events = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var both = new CountdownEvent(2);
        // One watcher over both folders, so the order of its events is the order on the disk.
        using var w = new FileSystemWatcher(t.Path) { IncludeSubdirectories = true, NotifyFilter = NotifyFilters.FileName };
        void On(string path) { if (path.EndsWith(".json") || path == f) { events.Enqueue(Path.GetExtension(path)); both.Signal(); } }
        w.Renamed += (_, e) => On(e.FullPath); // the record is written as .json.tmp first
        w.Deleted += (_, e) => On(e.FullPath);
        w.EnableRaisingEvents = true;
        q.Add(f, "x");
        Assert.True(both.Wait(10_000));
        Assert.Equal([".json", ".txt"], events);
    }

    [Fact]
    public void Add_WhenTheOriginalCannotBeDeleted_LeavesNoRecord()
    {
        if (TestUtil.IsAdmin()) Assert.Skip("yönetici, dosyayı yeniden başlatmada sildirebilir");
        var (t, q) = Make();
        using var _ = t;
        var f = Path.Combine(Directory.CreateDirectory(t.File("scan")).FullName, "a.txt");
        File.WriteAllText(f, "x");
        using var hold = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.Read);
        Assert.Throws<IOException>(() => q.Add(f, "x"));
        Assert.True(File.Exists(f));
        Assert.Empty(Directory.GetFiles(Path.Combine(t.File("app"), "quarantine")));
    }

    [Fact, Trait("Category", "Admin")]
    public void Add_LockedFile_PendingReboot()
    {
        if (!TestUtil.IsAdmin()) Assert.Skip("yönetici gerekir");
        var (t, q) = Make();
        using var _ = t;
        var f = TestUtil.WriteEicar(t.File("scan"));
        using var hold = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.Read);
        var item = q.Add(f, "x");
        Assert.True(item.PendingDeleteOnReboot);
    }
}

public class HandledFindingsTests
{
    [Fact]
    public void Check_KnowsWhatTheUserDealtWith_AndKeepsTheRest()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        p.EnsureCreated();
        var dir = Directory.CreateDirectory(t.File("scan")).FullName;
        TargetResult Make(string name)
        {
            var f = Path.Combine(dir, name);
            File.WriteAllText(f, name);
            return new(f, Analysis.FileFacts.Sha256Of(f), Verdict.Suspicious, [], [], [], null);
        }
        var (open, marked, quarantined, gone) = (Make("a"), Make("b"), Make("c"), Make("d"));
        TargetResult[] all = [open, marked, quarantined, gone, open with { Path = @"HKLM\Software\X", Sha256 = null }, open with { Path = @"C:\yok\a.zip->b.exe", Sha256 = null }];
        Assert.DoesNotContain(all, HandledFindings.Check(p).Invoke);

        new Scanning.Exclusions(p).MarkFalsePositive(marked);
        var item = new Quarantine(p).Add(quarantined.Path, "x");
        File.WriteAllText(quarantined.Path, "c"); // as when the original was in use and goes only at the next restart
        File.Delete(gone.Path);
        Assert.Equal([marked, quarantined, gone], all.Where(HandledFindings.Check(p)));

        File.WriteAllText(quarantined.Path, "başka içerik"); // a new file at the old place is a new finding
        Assert.False(HandledFindings.Check(p)(quarantined with { Sha256 = Analysis.FileFacts.Sha256Of(quarantined.Path) }));
        File.Delete(quarantined.Path);
        new Quarantine(p).Restore(item.Id);
        Assert.False(HandledFindings.Check(p)(quarantined));
    }
}

public class ProcessKillerTests
{
    [Fact]
    public void Kill_Critical_Refused()
    {
        var lsass = Process.GetProcessesByName("lsass").First();
        Assert.Equal(KillOutcome.RefusedCritical, ProcessKiller.Kill(lsass.Id));
        Assert.Equal(KillOutcome.RefusedCritical, ProcessKiller.Kill(Environment.ProcessId));
        Assert.Equal(KillOutcome.RefusedCritical, ProcessKiller.Kill(4));
    }

    [Fact]
    public void Kill_ChildProcess_Killed()
    {
        using var p = Process.Start(new ProcessStartInfo("ping.exe", "-n 30 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        Assert.Contains(p.Id, ProcessKiller.PidsForImage(@"C:\Windows\System32\PING.EXE"));
        Assert.Equal(KillOutcome.Killed, ProcessKiller.Kill(p.Id));
        Assert.True(p.WaitForExit(5000));
    }

    [Fact]
    public void Kill_Missing_NotFound() => Assert.Equal(KillOutcome.NotFound, ProcessKiller.Kill(999_999));
}

public class PersistenceRemoverTests
{
    readonly string TestRoot = $@"Software\VirusScannerTest\{Guid.NewGuid():N}";

    [Fact]
    public void Remove_RunKey_ThenUndo()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false);
        try
        {
            var sub = TestRoot + @"\Run";
            using (var k = Registry.CurrentUser.CreateSubKey(sub)) k.SetValue("Evil", "\"C:\\x\\evil.exe\" /q");
            var entry = new PersistenceEntry(PersistenceKind.RunKey, @"HKCU\" + sub, "Evil", "\"C:\\x\\evil.exe\" /q", @"C:\x\evil.exe", null);

            var remover = new PersistenceRemover(p);
            var rec = remover.Remove(entry);
            using (var k = Registry.CurrentUser.OpenSubKey(sub)!) Assert.Null(k.GetValue("Evil"));
            Assert.Single(remover.List());

            remover.Undo(rec.Id);
            using (var k = Registry.CurrentUser.OpenSubKey(sub)!) Assert.Equal("\"C:\\x\\evil.exe\" /q", k.GetValue("Evil"));
            Assert.Empty(remover.List());
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false); }
    }

    [Fact]
    public void UnnamedRunValue_IsCollected_Removed_AndRestored()
    {
        using var t = TestUtil.TempDir();
        try
        {
            const string run = @"\Software\Microsoft\Windows\CurrentVersion\Run";
            using (var k = Registry.CurrentUser.CreateSubKey(TestRoot + run)) k.SetValue("", @"C:\x\evil.exe");
            using var hkcu = Registry.CurrentUser.OpenSubKey(TestRoot)!;
            using var hklm = Registry.CurrentUser.CreateSubKey(TestRoot + @"\HKLM");
            var entry = Assert.Single(new Persistence.PersistenceCollector(hklm, hkcu, t.Path, includeWmi: false, includeBrowsers: false, includeStartupFolders: false).Collect());
            Assert.Equal("(Varsayılan)", entry.DisplayName);

            var remover = new PersistenceRemover(new AppPaths(t.File("app")));
            var rec = remover.Remove(entry);
            using (var k = Registry.CurrentUser.OpenSubKey(TestRoot + run)!) Assert.Null(k.GetValue(""));
            remover.Undo(rec.Id);
            using (var k = Registry.CurrentUser.OpenSubKey(TestRoot + run)!) Assert.Equal(@"C:\x\evil.exe", k.GetValue(""));
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false); }
    }

    [Fact]
    public void Undoable_LeavesOutWhatUndoCannotRestore_NewestFirst()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        RemovalRecord Rec(PersistenceKind k, int day) => new(Guid.NewGuid(), new(k, "l", k.ToString(), "c", null, null), "a", null, new(2026, 1, day, 0, 0, 0, default));
        JsonStore.Save(Path.Combine(p.Data, "removals.json"),
            new List<RemovalRecord> { Rec(PersistenceKind.RunKey, 1), Rec(PersistenceKind.Wmi, 2), Rec(PersistenceKind.StartupFolder, 3), Rec(PersistenceKind.Service, 4) });
        Assert.Equal([PersistenceKind.Service, PersistenceKind.RunKey], new PersistenceRemover(p).Undoable().Select(r => r.Entry.Kind));
    }

    [Fact]
    public void Undo_WhenItFails_KeepsTheRecord()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        var rec = new RemovalRecord(Guid.NewGuid(), new(PersistenceKind.ScheduledTask, "l", @"\VirusScannerTest-yok", "c", null, null), "a", null, DateTimeOffset.Now);
        JsonStore.Save(Path.Combine(p.Data, "removals.json"), new List<RemovalRecord> { rec });
        var remover = new PersistenceRemover(p);
        Assert.Throws<InvalidOperationException>(() => remover.Undo(rec.Id));
        Assert.Single(remover.Undoable());
    }

    [Fact]
    public void Remove_Winlogon_RestoresDefaultInsteadOfDeleting()
    {
        using var t = TestUtil.TempDir();
        Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false);
        try
        {
            var sub = TestRoot + @"\Winlogon";
            using (var k = Registry.CurrentUser.CreateSubKey(sub)) k.SetValue("Shell", "explorer.exe, C:\\x\\evil.exe");
            var entry = new PersistenceEntry(PersistenceKind.Winlogon, @"HKCU\" + sub, "Shell", "explorer.exe, C:\\x\\evil.exe", null, null);
            new PersistenceRemover(new AppPaths(t.Path)).Remove(entry);
            using var k2 = Registry.CurrentUser.OpenSubKey(sub)!;
            Assert.Equal("explorer.exe", k2.GetValue("Shell"));

            using (var k = Registry.CurrentUser.CreateSubKey(sub)) k.SetValue("Userinit", @"X:\evil.exe,");
            new PersistenceRemover(new AppPaths(t.Path)).Remove(entry with { Name = "Userinit", Command = @"X:\evil.exe," });
            using var k3 = Registry.CurrentUser.OpenSubKey(sub)!;
            Assert.Equal(Path.Combine(Environment.SystemDirectory, "userinit.exe") + ",", k3.GetValue("Userinit"));
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false); }
    }

    [Fact]
    public void Remove_BrowserExtension_ManualOnly()
    {
        using var t = TestUtil.TempDir();
        var rec = new PersistenceRemover(new AppPaths(t.Path)).Remove(
            new PersistenceEntry(PersistenceKind.BrowserExtension, "Chrome · Default", "X", @"C:\ext", null, null));
        Assert.Equal("Elle kaldırılmalı", rec.Action);
    }
}
