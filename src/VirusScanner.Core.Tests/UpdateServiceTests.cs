using System.IO.Compression;
using System.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.Win32;
using VirusScanner.Core.Engines;
using VirusScanner.Core.SystemInfo;

namespace VirusScanner.Core.Tests;

public class UpdateServiceTests
{
    static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-18T12:00:00Z");

    [Theory]
    [InlineData(null, true)]
    [InlineData(23, false)]
    [InlineData(25, true)]
    public void IsDue_Cases(int? hoursAgo, bool due) =>
        Assert.Equal(due, UpdateService.IsDue(hoursAgo is null ? null : Now.AddHours(-hoursAgo.Value), TimeSpan.FromHours(24), Now));

    [Theory]
    [InlineData("Time:    0.2s, ETA:  4m 15s [                         ]   17.34KiB/22.36MiB", 0)]
    [InlineData("Time:   12.0s, ETA:    0s [=============            ]   11.18MiB/22.36MiB", 50)]
    [InlineData("Time:   20.1s, ETA:    0s [=========================]   22.36MiB/22.36MiB", 100)]
    [InlineData("daily database available for download (remote version: 28187)", null)]
    public void FreshclamPercent_ParsesProgressLine(string line, int? pct) => Assert.Equal(pct, UpdateService.FreshclamPercent(line));

    [Fact]
    public async Task ProcessRunner_StreamsCarriageReturnSegments()
    {
        var got = new List<string>();
        var r = await ProcessRunner.RunAsync("cmd.exe", ["/c", "(echo a)&(echo b)"], TimeSpan.FromSeconds(10), CancellationToken.None, onOutput: got.Add);
        Assert.Equal(["a", "b"], got);
        Assert.Equal("", r.StdOut);
    }

    static UpdateService Service(AppPaths p, Func<HttpRequestMessage, int, HttpResponseMessage> respond) =>
        new(p, new HttpClient(new FakeHandler(respond)), new FakeTimeProvider(Now));

    [Fact]
    public async Task Kvrt_BadSignature_NotInstalled()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        var s = Service(p, (_, _) => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([(byte)'M', (byte)'Z', 1, 2, 3]) });
        var line = await s.UpdateKvrtAsync(CancellationToken.None);
        Assert.False(File.Exists(Path.Combine(p.Engines, "KVRT.exe")));
        Assert.Contains("imza", line);
    }

    // Real URL as published on the download page (2026-11): the path repeats itself and this exact form is the one that returns 200.
    const string MsrtLink = "https://download.microsoft.com/download/2/c/5/2c563b99-54d9-4d85-a82b-45d3cd2f53ce/Windows-KB890830-x64-V2/c/5/2c563b99-54d9-4d85-a82b-45d3cd2f53ce/Windows-KB890830-x64-V5.146.exe";

    [Fact]
    public void Msrt_LinkParsedFromDetailsPage()
    {
        // Fragment copied from https://www.microsoft.com/en-us/download/details.aspx?id=9905
        var html = "as a standalone tool available here for download.\",\"downloadFile\":[{\"isPrimary\":\"False\",\"name\":\"Windows-KB890830-x64-V5.146.exe\",\"url\":\""
                   + MsrtLink + "\",\"size\":\"87720408\"},{\"isPrimary\":\"False\",\"name\":\"Windows-KB890830-V5.146.exe\",\"url\":\"https://download.microsoft.com/x/Windows-KB890830-V5.146.exe\"}]";
        Assert.Equal(MsrtLink, UpdateService.FindMsrtLink(html));
        Assert.Null(UpdateService.FindMsrtLink("<html>yok</html>"));
    }

    [Fact]
    public async Task Msrt_SignedButNotMsrt_Rejected()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        File.WriteAllText(Path.Combine(p.Engines, "Windows-KB890830-x64-V5.128.exe"), "old");
        var otherMsTool = TestUtil.FindEmbeddedMicrosoftSignedExe();
        if (otherMsTool is null) Assert.Skip("Gömülü Microsoft imzalı exe bulunamadı");
        var urls = new List<string>();
        var s = Service(p, (req, _) =>
        {
            urls.Add(req.RequestUri!.ToString());
            return req.RequestUri!.Host == "www.microsoft.com"
                ? FakeHandler.Json($"\"name\":\"Windows-KB890830-x64-V5.146.exe\",\"url\":\"{MsrtLink}\",\"size\":\"1\"")
                // Microsoft-signed but a different product (like MSERT behind the old fwlink)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(File.ReadAllBytes(otherMsTool)) };
        });
        var line = await s.UpdateMsrtAsync(CancellationToken.None);
        Assert.Contains("MSRT değil", line);
        Assert.Equal([UpdateService.MsrtPageUrl, MsrtLink], urls);
        Assert.Equal(["Windows-KB890830-x64-V5.128.exe"], Directory.GetFiles(p.Engines).Select(Path.GetFileName));
    }

    [Fact]
    public async Task FileInUse_FailsOnlyItsOwnStep()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        JsonStore.Save(Path.Combine(p.Data, "state.json"), new UpdateState(Now, Now, null)); // only the IP lists are due
        foreach (var exe in new[] { "KVRT.exe", "Windows-KB890830-x64-V5.1.exe" })
        {
            File.WriteAllText(Path.Combine(p.Engines, exe), "x");
            File.SetLastWriteTimeUtc(Path.Combine(p.Engines, exe), Now.UtcDateTime);
        }
        // Windows answers "access denied" when a running exe is replaced, and the same for a read-only file.
        var target = Path.Combine(p.Intel, Network.ThreatIntel.FeodoFile);
        File.WriteAllText(target, "eski");
        File.SetAttributes(target, FileAttributes.ReadOnly);
        try
        {
            var line = Assert.Single(await Service(p, (_, _) => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("") }).RunAsync(false, null, CancellationToken.None));
            Assert.StartsWith("IP listeleri: başarısız", line);
            Assert.Equal("eski", File.ReadAllText(target));
        }
        finally { File.SetAttributes(target, FileAttributes.Normal); }
    }

    [Fact]
    public async Task Intel_DownloadsAllLists()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        var s = Service(p, (req, _) => FakeHandler.Json(req.RequestUri!.Host switch
        {
            var h when h.Contains("spamhaus") => "{\"cidr\":\"1.2.3.0/24\",\"sblid\":\"SBL1\"}",
            var h when h.Contains("abuse.ch") => "# feodo\n9.9.9.1\n",
            _ => "9.9.9.2\n",
        }));
        await s.UpdateIntelAsync(CancellationToken.None);
        Assert.Equal(3, Directory.GetFiles(p.Intel).Length);
        Assert.Equal(3, Network.ThreatIntel.Load(p).Count);
    }

    [Fact, Trait("Category", "Integration")]
    public async Task YaraCompileFails_KeepsOldCompiled()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        var compiled = EngineFactory.CompiledRulesPath(p);
        File.WriteAllText(compiled, "old");
        var zipBytes = new MemoryStream();
        using (var z = new ZipArchive(zipBytes, ZipArchiveMode.Create, true))
        using (var w = new StreamWriter(z.CreateEntry("packages/core/yara-rules-core.yar").Open()))
            w.Write("rule broken { condition: this is not yara }");
        var s = Service(p, (_, _) => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(zipBytes.ToArray()) });
        var line = await s.UpdateYaraAsync(CancellationToken.None);
        Assert.Equal("old", File.ReadAllText(compiled));
        Assert.Contains("derlenemedi", line);
    }

    [Fact, Trait("Category", "Integration")]
    public async Task Yara_GoodRules_Compiled()
    {
        using var t = TestUtil.TempDir();
        var p = new AppPaths(t.Path);
        p.EnsureCreated();
        var zipBytes = new MemoryStream();
        using (var z = new ZipArchive(zipBytes, ZipArchiveMode.Create, true))
        using (var w = new StreamWriter(z.CreateEntry("packages/core/yara-rules-core.yar").Open()))
            w.Write("rule ok_rule { strings: $a = \"EICAR-STANDARD\" condition: $a }");
        var s = Service(p, (_, _) => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(zipBytes.ToArray()) });
        await s.UpdateYaraAsync(CancellationToken.None);
        Assert.True(File.Exists(EngineFactory.CompiledRulesPath(p)));
        Assert.NotNull(JsonStore.Load<UpdateState?>(Path.Combine(p.Data, "state.json"), () => null)?.Yara);
    }
}

public class ContextMenuTests
{
    [Fact]
    public void ContextMenu_EnableDisable_TestRoot()
    {
        var sub = $@"Software\VirusScannerTest\{Guid.NewGuid():N}\Classes";
        using var root = Registry.CurrentUser.CreateSubKey(sub);
        try
        {
            Assert.False(ContextMenu.IsEnabled(root));
            ContextMenu.Enable(@"C:\Apps\VirusScanner.exe", root);
            Assert.True(ContextMenu.IsEnabled(root));
            using (var cmd = root.OpenSubKey(@"*\shell\VirusScanner\command")!)
                Assert.Equal("\"C:\\Apps\\VirusScanner.exe\" --analyze \"%1\"", cmd.GetValue(""));
            using (var dir = root.OpenSubKey(@"Directory\shell\VirusScanner\command")!)
                Assert.Equal("\"C:\\Apps\\VirusScanner.exe\" --scan \"%1\"", dir.GetValue(""));
            ContextMenu.Disable(root);
            Assert.False(ContextMenu.IsEnabled(root));
            Assert.Null(root.OpenSubKey(@"*\shell\VirusScanner"));
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(sub, false); }
    }
}
