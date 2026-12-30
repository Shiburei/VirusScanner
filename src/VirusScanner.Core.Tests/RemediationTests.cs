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

    [Fact]
    public void Add_RefusesAFileTooLargeForMemory_AndLeavesIt()
    {
        var (t, q) = Make();
        using var _ = t;
        var f = Path.Combine(Directory.CreateDirectory(t.File("scan")).FullName, "big.bin");
        using (var fs = File.Create(f)) fs.SetLength(3L << 30); // allocated, never written
        Assert.Contains("çok büyük", Assert.Throws<IOException>(() => q.Add(f, "x")).Message);
        Assert.True(File.Exists(f));
        Assert.Empty(q.List());
    }

    [Fact]
    public void Add_RefusesWindowsEventLogs()
    {
        var (t, q) = Make();
        using var _ = t;
        // A name that does not exist: a real log must never depend on this test passing.
        var log = Path.Combine(Environment.SystemDirectory, "winevt", "Logs", "VirusScannerTest-yok.evtx");
        Assert.Contains("olay günlüğü", Assert.Throws<IOException>(() => q.Add(log, "x")).Message);
    }

    [Theory]
    [InlineData(5)] // shorter than the header
    [InlineData(null)] // one changed byte
    public void Restore_DamagedItem_IsAnIoError_AndKeepsTheRecord(int? length)
    {
        var (t, q) = Make();
        using var _ = t;
        var f = Path.Combine(Directory.CreateDirectory(t.File("scan")).FullName, "a.txt");
        File.WriteAllText(f, "x");
        var item = q.Add(f, "x");
        var blob = Path.Combine(t.File("app"), "quarantine", item.Id + ".qbin");
        var bytes = File.ReadAllBytes(blob);
        bytes[^1] ^= 1;
        File.WriteAllBytes(blob, bytes[..(length ?? bytes.Length)]);
        Assert.Contains("bozuk", Assert.Throws<IOException>(() => q.Restore(item.Id)).Message);
        Assert.False(File.Exists(f));
        Assert.Single(q.List());
    }

    [Theory]
    [InlineData("x", null)] // the original is still there: nothing to write
    [InlineData("daha yeni", "a (geri yüklendi).txt")]
    public void Restore_CancelsThePendingDelete_AndKeepsTheOriginal(string onDisk, string? copy)
    {
        using var t = TestUtil.TempDir();
        using var reg = new TestPendingDeletes();
        var p = new AppPaths(t.File("app"));
        var q = new Quarantine(p, reg.Pending);
        var f = Path.Combine(Directory.CreateDirectory(t.File("scan")).FullName, "a.txt");
        File.WriteAllText(f, "x");
        var item = q.Add(f, "x");
        // As when the original was in use: it is still on the disk and goes at the next restart.
        File.WriteAllText(f, onDisk);
        JsonStore.Save(Path.Combine(p.Quarantine, item.Id + ".json"), item with { PendingDeleteOnReboot = true });
        var other = item with { Id = Guid.NewGuid(), PendingDeleteOnReboot = true };
        File.Copy(Path.Combine(p.Quarantine, item.Id + ".qbin"), Path.Combine(p.Quarantine, other.Id + ".qbin"));
        JsonStore.Save(Path.Combine(p.Quarantine, other.Id + ".json"), other);
        string[] foreign = [@"\??\C:\baska.tmp", "", @"\??\" + f + ".old", "", @"\??\" + f, @"!\??\C:\yeni.txt"];
        reg.Set([@"*1\??\" + f, "", .. foreign, @"\??\" + f.ToUpperInvariant(), ""]);

        Assert.Equal(copy is null ? f : Path.Combine(t.File("scan"), copy), q.Restore(item.Id));
        Assert.Equal(foreign, reg.Get()); // other programs' entries stay, also a rename of the same file
        Assert.Equal(onDisk, File.ReadAllText(f));
        Assert.Equal(copy is null ? 1 : 2, Directory.GetFiles(t.File("scan")).Length);
        Assert.False(Assert.Single(q.List()).PendingDeleteOnReboot);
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

/// <summary>Stands in for the list Windows keeps under HKLM, so no test touches the real one.</summary>
sealed class TestPendingDeletes : IDisposable
{
    readonly string _key = $@"Software\VirusScannerTest\{Guid.NewGuid():N}";
    readonly RegistryKey _k;
    public TestPendingDeletes() { _k = Registry.CurrentUser.CreateSubKey(_key); Pending = new(Registry.CurrentUser, _key); }
    public PendingDeletes Pending { get; }
    public void Set(string[] entries) => _k.SetValue("PendingFileRenameOperations", entries, RegistryValueKind.MultiString);
    public string[]? Get() => _k.GetValue("PendingFileRenameOperations") as string[];
    public void Dispose() { _k.Dispose(); Registry.CurrentUser.DeleteSubKeyTree(_key, false); }
}

public class HandledFindingsTests
{
    [Fact]
    public void QuarantinedFileThatCameBack_IsListedAgain_ButNotForOtherContent()
    {
        using var t = TestUtil.TempDir();
        using var reg = new TestPendingDeletes();
        var p = new AppPaths(t.File("app"));
        var f = Path.Combine(Directory.CreateDirectory(t.File("scan")).FullName, "a.exe");
        File.WriteAllText(f, "x");
        var finding = new TargetResult(f, Analysis.FileFacts.Sha256Of(f), Verdict.Malicious, [], [], [], null);
        new Quarantine(p, reg.Pending).Add(f, "x");
        bool Handled(TargetResult r) => HandledFindings.Check(p, reg.Pending)(r);
        Assert.True(Handled(finding));

        File.WriteAllText(f, "x");
        Assert.False(Handled(finding));
        Assert.False(Handled(finding with { Sha256 = null }));
        File.WriteAllText(f, "temiz sürüm"); // a new version in its place does not bring the old finding back
        Assert.True(Handled(finding));
    }

    [Fact]
    public void FindingOnADriveThatIsNotConnected_IsNotGone_UnlessItIsInQuarantine()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.File("app"));
        var drive = "QWXYZ".Select(c => $@"{c}:\").First(d => !Directory.Exists(d));
        var finding = new TargetResult(drive + "a.exe", "ab", Verdict.Malicious, [], [], [], null);
        Assert.False(HandledFindings.Check(p)(finding));
        Assert.True(HandledFindings.IsDisconnected(finding));
        Assert.DoesNotContain([finding with { Path = t.File("yok.exe") }, finding with { Path = "MSRT" }, finding with { Path = @"HKLM\Software\X" }], HandledFindings.IsDisconnected);

        var item = new QuarantineItem(Guid.NewGuid(), finding.Path, "ab", "x", DateTimeOffset.Now, null, false);
        JsonStore.Save(Path.Combine(p.Quarantine, item.Id + ".json"), item);
        File.WriteAllText(Path.Combine(p.Quarantine, item.Id + ".qbin"), "");
        Assert.True(HandledFindings.Check(p)(finding));
    }

    [Fact]
    public void Check_KnowsWhatTheUserDealtWith_AndKeepsTheRest()
    {
        using var t = TestUtil.TempDir();
        using var reg = new TestPendingDeletes();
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
        reg.Set([@"\??\" + quarantined.Path, ""]);
        File.Delete(gone.Path);
        Assert.Equal([marked, quarantined, gone], all.Where(HandledFindings.Check(p, reg.Pending)));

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
    public void Remove_WhenTheUndoRecordCannotBeSaved_ChangesNothing()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        Directory.CreateDirectory(Path.Combine(p.Data, "removals.json")); // a folder in its place, so saving fails
        try
        {
            using var k = Registry.CurrentUser.CreateSubKey(TestRoot);
            k.SetValue("Evil", "evil.exe");
            k.SetValue("Shell", "evil.exe");
            var remover = new PersistenceRemover(p);
            foreach (var (kind, name) in new[] { (PersistenceKind.RunKey, "Evil"), (PersistenceKind.Winlogon, "Shell") })
            {
                var e = Record.Exception(() => remover.Remove(new(kind, @"HKCU\" + TestRoot, name, "evil.exe", null, null)));
                Assert.True(e is IOException or UnauthorizedAccessException, e?.ToString());
                Assert.Equal("evil.exe", k.GetValue(name));
            }
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false); }
    }

    [Fact]
    public void Remove_WhenItFails_LeavesNoRecord()
    {
        using var t = TestUtil.TempDir();
        var remover = new PersistenceRemover(new AppPaths(t.Path));
        Assert.Throws<InvalidOperationException>(() => remover.Remove(new(PersistenceKind.ScheduledTask, "l", @"\VirusScannerTest-yok", "c", null, null)));
        Assert.Empty(remover.List());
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
