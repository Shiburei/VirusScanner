using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace VirusScanner.Core.VirusTotal;

/// <summary>VirusTotal API v3. Free tier: 4 requests per minute (enforced here), 500 per day.</summary>
public sealed class VtClient : IVtLookup
{
    const string Api = "https://www.virustotal.com/api/v3";
    const long DirectUploadMax = 32L * 1024 * 1024;
    const long UploadMax = 650L * 1024 * 1024;
    const int RequestsPerWindow = 4;
    static readonly TimeSpan Window = TimeSpan.FromSeconds(60);
    static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(20);
    static readonly TimeSpan PollLimit = TimeSpan.FromMinutes(10);

    readonly HttpClient _http;
    readonly string _apiKey;
    readonly TimeProvider _time;
    readonly SemaphoreSlim _gate = new(1, 1);
    readonly Queue<DateTimeOffset> _sent = new();

    public VtClient(HttpClient http, string apiKey, TimeProvider? time = null)
    {
        _http = http; _apiKey = apiKey; _time = time ?? TimeProvider.System;
    }

    public static VtClient? FromStore(ApiKeyStore store, HttpClient? http = null)
    {
        var key = store.Load();
        return key is null ? null : new VtClient(http ?? new HttpClient { Timeout = TimeSpan.FromMinutes(10) }, key);
    }

    /// <summary>How long a fresh client needs for this many lookups: a full window after every 4, plus about a second per request.</summary>
    public static TimeSpan Estimate(int lookups) => lookups <= 0 ? TimeSpan.Zero : Window * ((lookups - 1) / RequestsPerWindow) + TimeSpan.FromSeconds(lookups);

    async Task ThrottleAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var now = _time.GetUtcNow();
            while (_sent.Count > 0 && now - _sent.Peek() >= Window) _sent.Dequeue();
            if (_sent.Count >= RequestsPerWindow)
            {
                await Task.Delay(_sent.Peek() + Window - now, _time, ct);
                _sent.Dequeue();
            }
            _sent.Enqueue(_time.GetUtcNow());
        }
        finally { _gate.Release(); }
    }

    sealed class VtError(string message) : Exception(message);

    /// <summary>Sends with throttle; one retry after 60 s on 429. Throws VtError with a Turkish message.</summary>
    async Task<HttpResponseMessage> SendAsync(Func<HttpRequestMessage> make, CancellationToken ct)
    {
        for (int attempt = 0; ; attempt++)
        {
            await ThrottleAsync(ct);
            HttpResponseMessage resp;
            try
            {
                var req = make();
                req.Headers.Add("x-apikey", _apiKey);
                resp = await _http.SendAsync(req, ct);
            }
            catch (HttpRequestException) { throw new VtError("VirusTotal'a ulaşılamadı"); }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new VtError("VirusTotal'a ulaşılamadı"); }

            if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) throw new VtError("API anahtarı geçersiz");
            if (resp.StatusCode == HttpStatusCode.TooManyRequests)
            {
                if (attempt >= 1) throw new VtError("VirusTotal kotası doldu");
                await Task.Delay(Window, _time, ct);
                continue;
            }
            return resp;
        }
    }

    public async Task<VtResult> LookupAsync(string sha256, CancellationToken ct)
    {
        try
        {
            using var resp = await SendAsync(() => new HttpRequestMessage(HttpMethod.Get, $"{Api}/files/{sha256}"), ct);
            if (resp.StatusCode == HttpStatusCode.NotFound) return VtResult.NotFoundFor(sha256);
            if (!resp.IsSuccessStatusCode) return VtResult.Unavailable($"VirusTotal hatası: HTTP {(int)resp.StatusCode}");
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            return ParseFile(doc.RootElement, sha256);
        }
        catch (VtError e) { return VtResult.Unavailable(e.Message); }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException) { return VtResult.Unavailable("VirusTotal yanıtı okunamadı"); }
    }

    public async Task<VtResult> LookupIpAsync(string ip, CancellationToken ct)
    {
        try
        {
            using var resp = await SendAsync(() => new HttpRequestMessage(HttpMethod.Get, $"{Api}/ip_addresses/{ip}"), ct);
            if (resp.StatusCode == HttpStatusCode.NotFound) return new VtResult(VtStatus.NotFound, 0, 0, 0, [], null, null);
            if (!resp.IsSuccessStatusCode) return VtResult.Unavailable($"VirusTotal hatası: HTTP {(int)resp.StatusCode}");
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            return ParseFile(doc.RootElement, ip) with { Permalink = $"https://www.virustotal.com/gui/ip-address/{ip}" };
        }
        catch (VtError e) { return VtResult.Unavailable(e.Message); }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException) { return VtResult.Unavailable("VirusTotal yanıtı okunamadı"); }
    }

    internal static VtResult ParseFile(JsonElement root, string sha256)
    {
        var attr = root.GetProperty("data").GetProperty("attributes");
        int mal = 0, sus = 0, total = 0;
        if (attr.TryGetProperty("last_analysis_stats", out var stats))
            foreach (var p in stats.EnumerateObject())
            {
                var v = p.Value.ValueKind == JsonValueKind.Number ? p.Value.GetInt32() : 0;
                total += v;
                if (p.Name == "malicious") mal = v;
                if (p.Name == "suspicious") sus = v;
            }
        var engines = new List<VtEngineResult>();
        if (attr.TryGetProperty("last_analysis_results", out var results))
            foreach (var p in results.EnumerateObject())
                engines.Add(new(p.Name,
                    p.Value.TryGetProperty("category", out var c) ? c.GetString() ?? "" : "",
                    p.Value.TryGetProperty("result", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : null));
        return new VtResult(VtStatus.Found, mal, sus, total, engines, VtResult.VtPermalink(sha256), null);
    }

    public async Task<VtResult> UploadAndWaitAsync(string path, IProgress<string>? progress, CancellationToken ct)
    {
        var len = new FileInfo(path).Length;
        if (len > UploadMax) return VtResult.Unavailable("VirusTotal 650 MB'tan büyük dosya kabul etmiyor");
        var sha = Analysis.FileFacts.Sha256Of(path);
        try
        {
            var url = $"{Api}/files";
            if (len > DirectUploadMax)
            {
                using var u = await SendAsync(() => new HttpRequestMessage(HttpMethod.Get, $"{Api}/files/upload_url"), ct);
                using var ud = JsonDocument.Parse(await u.Content.ReadAsStringAsync(ct));
                url = ud.RootElement.GetProperty("data").GetString()!;
            }

            progress?.Report("Dosya VirusTotal'a yükleniyor…");
            string analysisId;
            await using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                using var resp = await SendAsync(() =>
                {
                    fs.Position = 0;
                    var file = new StreamContent(fs);
                    file.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                    var form = new MultipartFormDataContent { { file, "file", Path.GetFileName(path) } };
                    return new HttpRequestMessage(HttpMethod.Post, url) { Content = form };
                }, ct);
                if (!resp.IsSuccessStatusCode) return VtResult.Unavailable($"Yükleme başarısız: HTTP {(int)resp.StatusCode}");
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
                analysisId = doc.RootElement.GetProperty("data").GetProperty("id").GetString()!;
            }

            var started = _time.GetUtcNow();
            while (true)
            {
                progress?.Report("VirusTotal analizi bekleniyor…");
                using var a = await SendAsync(() => new HttpRequestMessage(HttpMethod.Get, $"{Api}/analyses/{analysisId}"), ct);
                using var ad = JsonDocument.Parse(await a.Content.ReadAsStringAsync(ct));
                if (ad.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("status").GetString() == "completed") break;
                if (_time.GetUtcNow() - started >= PollLimit) return VtResult.Unavailable("VirusTotal analizi 10 dakikada bitmedi");
                await Task.Delay(PollInterval, _time, ct);
            }
            return await LookupAsync(sha, ct);
        }
        catch (VtError e) { return VtResult.Unavailable(e.Message); }
        catch (JsonException) { return VtResult.Unavailable("VirusTotal yanıtı okunamadı"); }
        catch (KeyNotFoundException) { return VtResult.Unavailable("VirusTotal yanıtı okunamadı"); }
    }

    public async Task<IReadOnlyDictionary<string, VtResult>> LookupManyAsync(IReadOnlyList<string> sha256s, int max, CancellationToken ct)
    {
        var res = new Dictionary<string, VtResult>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in sha256s.Distinct(StringComparer.OrdinalIgnoreCase).Take(max))
            res[s] = await LookupAsync(s, ct);
        return res;
    }
}
