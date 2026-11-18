using System.Net;
using Microsoft.Extensions.Time.Testing;
using VirusScanner.Core.VirusTotal;

namespace VirusScanner.Core.Tests;

public sealed class FakeHandler(Func<HttpRequestMessage, int, HttpResponseMessage> respond) : HttpMessageHandler
{
    public List<HttpRequestMessage> Requests { get; } = [];
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        lock (Requests) Requests.Add(request);
        if (request.Content != null) request.Content.LoadIntoBufferAsync(ct).Wait(ct);
        return Task.FromResult(respond(request, Requests.Count));
    }

    public static HttpResponseMessage Json(string json, HttpStatusCode code = HttpStatusCode.OK) =>
        new(code) { Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json") };
}

public class VtClientTests
{
    const string Sha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    static string Fixture(string n) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", n));

    static (VtClient, FakeHandler, FakeTimeProvider) Client(Func<HttpRequestMessage, int, HttpResponseMessage> respond)
    {
        var h = new FakeHandler(respond);
        var t = new FakeTimeProvider(DateTimeOffset.Parse("2026-11-18T10:00:00Z"));
        return (new VtClient(new HttpClient(h), "KEY", t), h, t);
    }

    static async Task<T> Drive<T>(Task<T> task, FakeTimeProvider t, TimeSpan step)
    {
        for (int i = 0; i < 200 && !task.IsCompleted; i++) { await Task.Delay(5); t.Advance(step); }
        return await task;
    }

    [Fact]
    public async Task Lookup_Found_ParsesStatsAndEngines()
    {
        var (c, h, _) = Client((_, _) => FakeHandler.Json(Fixture("vt-file-found.json")));
        var r = await c.LookupAsync(Sha, CancellationToken.None);
        Assert.Equal(VtStatus.Found, r.Status);
        Assert.Equal(12, r.Malicious);
        Assert.Equal(1, r.Suspicious);
        Assert.Equal(70, r.Total);
        Assert.Contains(r.Engines, e => e.Engine == "Kaspersky" && e.Result == "EICAR-Test-File" && e.Category == "malicious");
        Assert.Equal($"https://www.virustotal.com/gui/file/{Sha}", r.Permalink);
        var req = Assert.Single(h.Requests);
        Assert.Equal($"https://www.virustotal.com/api/v3/files/{Sha}", req.RequestUri!.ToString());
        Assert.Equal("KEY", req.Headers.GetValues("x-apikey").Single());
    }

    [Fact]
    public async Task Lookup_404_NotFound()
    {
        var (c, _, _) = Client((_, _) => FakeHandler.Json("{\"error\":{\"code\":\"NotFoundError\"}}", HttpStatusCode.NotFound));
        Assert.Equal(VtStatus.NotFound, (await c.LookupAsync(Sha, CancellationToken.None)).Status);
    }

    [Fact]
    public async Task Lookup_401_Unavailable_KeyMessage()
    {
        var (c, _, _) = Client((_, _) => FakeHandler.Json("{}", HttpStatusCode.Unauthorized));
        var r = await c.LookupAsync(Sha, CancellationToken.None);
        Assert.Equal(VtStatus.Unavailable, r.Status);
        Assert.Equal("API anahtarı geçersiz", r.Error);
    }

    [Fact]
    public async Task Lookup_429Twice_Unavailable_Quota()
    {
        var (c, h, t) = Client((_, _) => FakeHandler.Json("{}", HttpStatusCode.TooManyRequests));
        var r = await Drive(c.LookupAsync(Sha, CancellationToken.None), t, TimeSpan.FromSeconds(10));
        Assert.Equal(VtStatus.Unavailable, r.Status);
        Assert.Equal("VirusTotal kotası doldu", r.Error);
        Assert.Equal(2, h.Requests.Count);
    }

    [Fact]
    public async Task Lookup_NetworkError_Unavailable()
    {
        var (c, _, _) = Client((_, _) => throw new HttpRequestException("no route"));
        var r = await c.LookupAsync(Sha, CancellationToken.None);
        Assert.Equal(VtStatus.Unavailable, r.Status);
        Assert.Equal("VirusTotal'a ulaşılamadı", r.Error);
    }

    [Fact]
    public async Task Lookup_UnexpectedBody_Unavailable()
    {
        var (c, _, _) = Client((_, _) => FakeHandler.Json("{\"data\":{}}"));
        Assert.Equal(VtStatus.Unavailable, (await c.LookupAsync(Sha, CancellationToken.None)).Status);
    }

    [Fact]
    public async Task RateLimit_FifthRequestWaits60s()
    {
        var (c, h, t) = Client((_, _) => FakeHandler.Json(Fixture("vt-file-found.json")));
        for (int i = 0; i < 4; i++) await c.LookupAsync(Sha, CancellationToken.None);
        var fifth = c.LookupAsync(Sha, CancellationToken.None);
        await Task.Delay(50);
        t.Advance(TimeSpan.FromSeconds(59));
        await Task.Delay(50);
        Assert.False(fifth.IsCompleted);
        Assert.Equal(4, h.Requests.Count);
        t.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(VtStatus.Found, (await fifth).Status);
    }

    [Fact]
    public async Task Upload_Small_PostsMultipart_ThenPolls()
    {
        using var tmp = TestUtil.TempDir();
        var f = TestUtil.WriteEicar(tmp.Path);
        int analysisCalls = 0;
        var (c, h, t) = Client((req, _) =>
        {
            var u = req.RequestUri!.AbsolutePath;
            if (req.Method == HttpMethod.Post && u == "/api/v3/files") return FakeHandler.Json("{\"data\":{\"type\":\"analysis\",\"id\":\"an1\"}}");
            if (u == "/api/v3/analyses/an1")
                return FakeHandler.Json(++analysisCalls == 1 ? "{\"data\":{\"attributes\":{\"status\":\"queued\"}}}" : "{\"data\":{\"attributes\":{\"status\":\"completed\"}}}");
            if (u == $"/api/v3/files/{Sha}") return FakeHandler.Json(Fixture("vt-file-found.json"));
            return FakeHandler.Json("{}", HttpStatusCode.NotFound);
        });
        var r = await Drive(c.UploadAndWaitAsync(f, null, CancellationToken.None), t, TimeSpan.FromSeconds(20));
        Assert.Equal(VtStatus.Found, r.Status);
        var post = h.Requests.First();
        Assert.Equal(HttpMethod.Post, post.Method);
        Assert.IsType<MultipartFormDataContent>(post.Content);
        Assert.Equal(2, analysisCalls);
    }

    [Fact]
    public async Task Upload_Over650MB_Unavailable()
    {
        using var tmp = TestUtil.TempDir();
        using (var fs = File.Create(tmp.File("big.bin"))) fs.SetLength(651L * 1024 * 1024);
        var (c, h, _) = Client((_, _) => FakeHandler.Json("{}"));
        var r = await c.UploadAndWaitAsync(tmp.File("big.bin"), null, CancellationToken.None);
        Assert.Equal(VtStatus.Unavailable, r.Status);
        Assert.Equal("VirusTotal 650 MB'tan büyük dosya kabul etmiyor", r.Error);
        Assert.Empty(h.Requests);
    }
}
