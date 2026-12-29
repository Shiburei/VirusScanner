using System.IO.Compression;
using System.Text;
using VirusScanner.Core.Analysis;

namespace VirusScanner.Core.Tests;

public class ContainerInspectorTests
{
    static void MakeZip(string path, params string[] entries)
    {
        using var z = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var e in entries)
        {
            using var w = new StreamWriter(z.CreateEntry(e).Open());
            w.Write("data " + e);
        }
    }

    [Fact]
    public void Zip_ListsEntries_DetectsEncrypted()
    {
        using var t = TestUtil.TempDir();
        var p = t.File("a.zip");
        MakeZip(p, "x.txt");
        var b = File.ReadAllBytes(p);
        b[6] |= 1; // local header general purpose flag
        for (int i = 0; i < b.Length - 4; i++)
            if (b[i] == 0x50 && b[i + 1] == 0x4B && b[i + 2] == 0x01 && b[i + 3] == 0x02) b[i + 8] |= 1; // central directory flag
        File.WriteAllBytes(p, b);

        var c = ContainerInspector.Inspect(p, "zip")!;
        Assert.Single(c.Entries);
        Assert.Equal("x.txt", c.Entries[0].Name);
        Assert.True(c.HasEncryptedEntries);
    }

    [Fact]
    public void Docm_HasMacros()
    {
        using var t = TestUtil.TempDir();
        MakeZip(t.File("a.docm"), "[Content_Types].xml", "word/document.xml", "word/vbaProject.bin");
        Assert.True(ContainerInspector.Inspect(t.File("a.docm"), "docx")!.HasMacros);
    }

    [Fact]
    public void Ole_HasMacros()
    {
        using var t = TestUtil.TempDir();
        var b = new List<byte> { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        b.AddRange(new byte[100]);
        b.AddRange(Encoding.Unicode.GetBytes("_VBA_PROJECT"));
        File.WriteAllBytes(t.File("a.doc"), b.ToArray());
        Assert.True(ContainerInspector.Inspect(t.File("a.doc"), "ole")!.HasMacros);
    }

    [Fact]
    public void Pdf_CountsActiveContent()
    {
        using var t = TestUtil.TempDir();
        File.WriteAllText(t.File("a.pdf"), "%PDF-1.4\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n");
        var c = ContainerInspector.Inspect(t.File("a.pdf"), "pdf")!;
        Assert.Equal(1, c.PdfAutoAction);
        Assert.True(c.PdfJavaScript >= 1);
        Assert.Equal(0, c.PdfLaunch);
    }

    [Fact]
    public void ExtractForScan_BlocksZipSlip()
    {
        using var t = TestUtil.TempDir();
        MakeZip(t.File("a.zip"), "../../evil.exe", "ok/inner.txt");
        var dest = Path.Combine(t.Path, "out");
        var (files, _) = ContainerInspector.ExtractForScan(t.File("a.zip"), dest);
        Assert.Equal(2, files.Count);
        Assert.All(files, f => Assert.StartsWith(dest + Path.DirectorySeparatorChar, f.Path));
        Assert.False(File.Exists(Path.Combine(t.Path, "evil.exe")));
    }

    [Fact]
    public void Inspect_TextFile_ReturnsNull()
    {
        using var t = TestUtil.TempDir();
        File.WriteAllText(t.File("a.txt"), "x");
        Assert.Null(ContainerInspector.Inspect(t.File("a.txt"), "unknown"));
    }

    [Fact]
    public void ExtractForScan_NamesWindowsDoesNotAllow_AreStillExtracted()
    {
        using var t = TestUtil.TempDir();
        var longName = new string('x', 300) + ".exe";
        MakeZip(t.File("a.zip"), "a|b?.txt", longName, "ok.txt");
        var (files, skipped) = ContainerInspector.ExtractForScan(t.File("a.zip"), t.File("out"));
        Assert.Equal(["a|b?.txt", longName, "ok.txt"], files.Select(f => f.Name));
        Assert.All(files, f => Assert.True(File.Exists(f.Path)));
        Assert.EndsWith(".exe", files[1].Path);
        Assert.Empty(skipped);
    }

    [Fact]
    public void ExtractForScan_StopsAtTheLimits_AndSaysWhatItSkipped()
    {
        using var t = TestUtil.TempDir();
        MakeZip(t.File("a.zip"), "1.txt", "a-much-longer-name.txt", "2.txt", "3.txt"); // 10, 27, 10 and 10 bytes
        var (files, skipped) = ContainerInspector.ExtractForScan(t.File("a.zip"), t.File("out"), maxEntryBytes: 15, maxTotalBytes: 25);
        Assert.Equal(["1.txt", "2.txt"], files.Select(f => f.Name));
        Assert.Equal(2, skipped.Count);
        Assert.StartsWith("a-much-longer-name.txt (", skipped[0]);
        Assert.Equal("3.txt (arşiv çok büyük)", skipped[1]);
    }
}
