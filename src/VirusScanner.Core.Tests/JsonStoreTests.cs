namespace VirusScanner.Core.Tests;

public class JsonStoreTests
{
    public sealed record Sample(string Name, int Count, List<string> Items);

    [Fact]
    public void JsonStore_RoundTrip()
    {
        using var t = TestUtil.TempDir();
        var f = t.File("s.json");
        var s = new Sample("ğüşİöç", 3, ["a", "b"]);
        JsonStore.Save(f, s);
        var back = JsonStore.Load(f, () => new Sample("x", 0, []));
        Assert.Equal(s.Name, back.Name);
        Assert.Equal(s.Count, back.Count);
        Assert.Equal(s.Items, back.Items);
        Assert.False(File.Exists(f + ".tmp"));
    }

    [Fact]
    public void JsonStore_MissingOrCorrupt_ReturnsFallback()
    {
        using var t = TestUtil.TempDir();
        var fb = new Sample("fallback", 0, []);
        Assert.Same(fb, JsonStore.Load(t.File("yok.json"), () => fb));
        File.WriteAllText(t.File("bad.json"), "{bozuk");
        Assert.Same(fb, JsonStore.Load(t.File("bad.json"), () => fb));
    }
}
