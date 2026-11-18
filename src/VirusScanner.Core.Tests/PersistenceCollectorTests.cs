using System.Text;
using Microsoft.Win32;
using VirusScanner.Core.Persistence;

namespace VirusScanner.Core.Tests;

public class CommandLineParserTests
{
    static string Win => Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    [Theory]
    [InlineData("\"C:\\Program Files\\A\\a.exe\" -x", @"C:\Program Files\A\a.exe")]
    [InlineData("%windir%\\system32\\rundll32.exe C:\\x\\y.dll,Run", @"C:\x\y.dll")]
    [InlineData("rundll32.exe \"C:\\x y\\z.dll\",Entry", @"C:\x y\z.dll")]
    [InlineData("regsvr32.exe /s C:\\x\\a.dll", @"C:\x\a.dll")]
    [InlineData("C:\\Program Files\\Common Files\\microsoft shared\\ClickToRun\\OfficeC2RClient.exe /frequentupdate", @"C:\Program Files\Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe")]
    [InlineData("C:\\Tools\\app.exe", @"C:\Tools\app.exe")]
    public void ResolveImage_Cases(string command, string expected) =>
        Assert.Equal(expected, CommandLineParser.ResolveImage(command), ignoreCase: true);

    [Fact]
    public void ResolveImage_BareSystemName() =>
        Assert.Equal(Path.Combine(Win, "System32", "svchost.exe"), CommandLineParser.ResolveImage("svchost.exe -k netsvcs"), ignoreCase: true);

    [Fact]
    public void ResolveImage_NtPrefixes()
    {
        Assert.Equal(Path.Combine(Win, @"System32\drivers\a.sys"), CommandLineParser.ResolveImage(@"\SystemRoot\System32\drivers\a.sys"), ignoreCase: true);
        Assert.Equal(Path.Combine(Win, @"System32\drivers\b.sys"), CommandLineParser.ResolveImage(@"System32\drivers\b.sys"), ignoreCase: true);
        Assert.Equal(@"C:\x\c.exe", CommandLineParser.ResolveImage(@"\??\C:\x\c.exe"), ignoreCase: true);
    }

    [Fact]
    public void ResolveImage_Empty_Null() => Assert.Null(CommandLineParser.ResolveImage("   "));
}

public class PersistenceCollectorTests
{
    readonly string TestRoot = $@"Software\VirusScannerTest\{Guid.NewGuid():N}";

    [Fact]
    public void Collect_RunKey_FromOverride()
    {
        using var t = TestUtil.TempDir();
        Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false);
        try
        {
            using (var run = Registry.CurrentUser.CreateSubKey(TestRoot + @"\HKCU\Software\Microsoft\Windows\CurrentVersion\Run"))
                run.SetValue("EvilUpdater", "\"C:\\Users\\Public\\evil.exe\" /bg");
            using var hkcu = Registry.CurrentUser.OpenSubKey(TestRoot + @"\HKCU")!;
            using var hklm = Registry.CurrentUser.CreateSubKey(TestRoot + @"\HKLM");
            var c = new PersistenceCollector(hklmOverride: hklm, hkcuOverride: hkcu, tasksDirOverride: t.Path,
                includeWmi: false, includeBrowsers: false, includeStartupFolders: false);
            var e = Assert.Single(c.Collect());
            Assert.Equal(PersistenceKind.RunKey, e.Kind);
            Assert.Equal("EvilUpdater", e.Name);
            Assert.Equal(@"C:\Users\Public\evil.exe", e.ImagePath);
            Assert.EndsWith(@"CurrentVersion\Run", e.Location);
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false); }
    }

    [Fact]
    public void Collect_ScheduledTask_FromXml()
    {
        using var t = TestUtil.TempDir();
        Directory.CreateDirectory(Path.Combine(t.Path, "Sub"));
        File.Copy(Path.Combine(AppContext.BaseDirectory, "Fixtures", "task.xml"), Path.Combine(t.Path, "Sub", "Updater"));
        File.WriteAllText(Path.Combine(t.Path, "Disabled"),
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "task.xml")).Replace("<Enabled>true</Enabled>", "<Enabled>false</Enabled>"),
            Encoding.Unicode);
        Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false);
        using var root = Registry.CurrentUser.CreateSubKey(TestRoot);
        try
        {
            var c = new PersistenceCollector(hklmOverride: root, hkcuOverride: root, tasksDirOverride: t.Path,
                includeWmi: false, includeBrowsers: false, includeStartupFolders: false);
            var e = Assert.Single(c.Collect());
            Assert.Equal(PersistenceKind.ScheduledTask, e.Kind);
            Assert.Equal(@"\Sub\Updater", e.Name);
            Assert.Equal(@"C:\Users\Public\updater.exe --silent", e.Command);
            Assert.Equal(@"C:\Users\Public\updater.exe", e.ImagePath);
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(TestRoot, false); }
    }

    [Fact]
    public void Collect_Live_ReturnsServicesWithSignatures()
    {
        var all = new PersistenceCollector().Collect();
        var svc = all.Where(e => e.Kind == PersistenceKind.Service).ToList();
        Assert.NotEmpty(svc);
        Assert.Contains(svc, e => e.Signature?.Status == SignatureStatus.Valid);
    }

    [Fact]
    public void Processes_IncludeOwnImage()
    {
        var images = ProcessCollector.ImagesAndModules();
        Assert.Contains(images, p => p.EndsWith("ntdll.dll", StringComparison.OrdinalIgnoreCase));
    }
}
