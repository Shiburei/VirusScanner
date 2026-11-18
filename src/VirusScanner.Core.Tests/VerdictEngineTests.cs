namespace VirusScanner.Core.Tests;

public class VerdictEngineTests
{
    static readonly SignatureInfo Unsigned = new(SignatureStatus.Unsigned, null, null, false);
    static readonly SignatureInfo Signed = new(SignatureStatus.Valid, "Microsoft Corporation", "AB", false);
    static Detection Clam(string n) => new("ClamAV", @"C:\x.exe", n, true);
    static Detection Yara(string n) => new("YARA", @"C:\x.exe", n, false);
    static VtResult Vt(int mal, int total = 70) => new(VtStatus.Found, mal, 0, total, [], null, null);
    static HeuristicHit H(int p, string d) => new("H", p, d);

    [Fact]
    public void Definitive_Detection_IsMalicious()
    {
        var (v, r) = VerdictEngine.Evaluate([Clam("Eicar-Test-Signature")], null, [], null);
        Assert.Equal(Verdict.Malicious, v);
        Assert.Contains("ClamAV: Eicar-Test-Signature", r);
    }

    [Fact]
    public void Vt_Five_IsMalicious()
    {
        var (v, r) = VerdictEngine.Evaluate([], Vt(5), [], null);
        Assert.Equal(Verdict.Malicious, v);
        Assert.Contains("VirusTotal: 5/70 motor zararlı dedi", r);
    }

    [Fact]
    public void Vt_Four_IsSuspicious() => Assert.Equal(Verdict.Suspicious, VerdictEngine.Evaluate([], Vt(4), [], null).Verdict);

    [Fact]
    public void Vt_Zero_IsClean() => Assert.Equal(Verdict.Clean, VerdictEngine.Evaluate([], Vt(0), [], null).Verdict);

    [Fact]
    public void Yara_Only_IsSuspicious()
    {
        var (v, r) = VerdictEngine.Evaluate([Yara("Susp_Packer")], null, [], null);
        Assert.Equal(Verdict.Suspicious, v);
        Assert.Contains("YARA kuralı: Susp_Packer", r);
    }

    [Fact]
    public void Heuristics_Three_Unsigned_IsSuspicious()
    {
        var (v, r) = VerdictEngine.Evaluate([], null, [H(1, "imzasız"), H(1, "yüksek entropi"), H(1, "şüpheli API")], Unsigned);
        Assert.Equal(Verdict.Suspicious, v);
        Assert.Contains("Sezgisel puan 3 (eşik 3): imzasız, yüksek entropi, şüpheli API", r);
    }

    [Fact]
    public void Heuristics_Three_ValidSigned_IsClean()
    {
        var (v, _) = VerdictEngine.Evaluate([], null, [H(1, "a"), H(1, "b"), H(1, "c")], Signed);
        Assert.Equal(Verdict.Clean, v);
    }

    [Fact]
    public void Malicious_Wins_And_AllReasonsKept()
    {
        var (v, r) = VerdictEngine.Evaluate([Clam("Win.Trojan.X"), Yara("R1")], Vt(2), [], null);
        Assert.Equal(Verdict.Malicious, v);
        Assert.Equal(3, r.Count);
    }

    [Fact]
    public void Vt_Unavailable_IsIgnored()
    {
        var (v, r) = VerdictEngine.Evaluate([], VtResult.Unavailable("kota"), [], null);
        Assert.Equal(Verdict.Clean, v);
        Assert.Equal(["Hiçbir motor veya sezgisel kontrol tehdit bulmadı"], r);
    }
}
