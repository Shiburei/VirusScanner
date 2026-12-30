using System.IO.Compression;
using VirusScanner.Core.Analysis;
using VirusScanner.Core.Engines;
using VirusScanner.Core.Network;

namespace VirusScanner.Core.SystemInfo;

public sealed record UpdateState(DateTimeOffset? ClamAv, DateTimeOffset? Yara, DateTimeOffset? Intel);

/// <summary>
/// Signature/rule/list updates (spec S14, S23). Runs only while the app is open: at start-up when an item is due, or on demand.
/// Downloaded executables are installed only after their Authenticode signature checks out.
/// </summary>
public sealed class UpdateService(AppPaths p, HttpClient http, TimeProvider? time = null)
{
    public const string YaraForgeUrl = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
    public const string KvrtUrl = "https://devbuilds.s.kaspersky-labs.com/devbuilds/KVRT/latest/full/KVRT.exe";
    public const string MsrtPageUrl = "https://www.microsoft.com/en-us/download/details.aspx?id=9905";
    static readonly TimeSpan Daily = TimeSpan.FromHours(24), KvrtMaxAge = TimeSpan.FromDays(7), MsrtMaxAge = TimeSpan.FromDays(35);

    readonly TimeProvider _time = time ?? TimeProvider.System;
    Action<string, int>? _percent; // (detail, percent) for the running step; set only during a first-run RunAsync
    string StateFile => Path.Combine(p.Data, "state.json");

    public UpdateState State => JsonStore.Load(StateFile, () => new UpdateState(null, null, null));
    void SaveState(Func<UpdateState, UpdateState> change) => JsonStore.Save(StateFile, change(State));

    public static bool IsDue(DateTimeOffset? last, TimeSpan interval, DateTimeOffset now) => last is null || now - last.Value >= interval;

    public async Task<IReadOnlyList<string>> RunAsync(bool force, IProgress<string>? progress, CancellationToken ct)
    {
        p.EnsureCreated();
        var now = _time.GetUtcNow();
        var s = State;
        var lines = new List<string>();
        // The first run downloads ~200 MB, so it shows percentages; routine updates keep the plain step label.
        var firstRun = s == new UpdateState(null, null, null);
        async Task Step(bool due, string label, Func<CancellationToken, Task<string>> run)
        {
            if (!force && !due) return;
            progress?.Report(label + "…");
            _percent = firstRun && progress is not null ? (detail, pct) => progress.Report($"{label}{detail}… %{pct}") : null;
            try { lines.Add(await run(ct)); }
            catch (Exception e) when (e is HttpRequestException or IOException or UnauthorizedAccessException or InvalidOperationException or TaskCanceledException or InvalidDataException)
            {
                if (ct.IsCancellationRequested) throw;
                lines.Add($"{label}: başarısız ({e.Message})");
            }
            finally { _percent = null; }
        }
        await Step(IsDue(s.ClamAv, Daily, now), "ClamAV imzaları", UpdateClamAvAsync);
        await Step(IsDue(s.Yara, Daily, now), "YARA kuralları", UpdateYaraAsync);
        await Step(IsDue(s.Intel, Daily, now), "IP listeleri", UpdateIntelAsync);
        await Step(FileAge("KVRT.exe") is not { } k || k >= KvrtMaxAge, "KVRT", UpdateKvrtAsync);
        await Step(MsrtAge() is not { } m || m >= MsrtMaxAge, "MSRT", UpdateMsrtAsync);
        if (lines.Count == 0) lines.Add("Her şey güncel.");
        progress?.Report(string.Join(" · ", lines));
        return lines;
    }

    TimeSpan? FileAge(string name)
    {
        var f = Path.Combine(p.Engines, name);
        return File.Exists(f) ? _time.GetUtcNow() - File.GetLastWriteTimeUtc(f) : null;
    }

    TimeSpan? MsrtAge()
    {
        var f = EngineLocator.InEngines(p, "Windows-KB890830-x64*.exe");
        return f is null ? null : _time.GetUtcNow() - File.GetLastWriteTimeUtc(f);
    }

    public async Task<string> UpdateClamAvAsync(CancellationToken ct)
    {
        var dir = EngineLocator.ClamAvDir() ?? throw new InvalidOperationException("ClamAV bulunamadı");
        Directory.CreateDirectory(Path.Combine(dir, "database")); // a fresh portable copy ships without its database
        string db = ""; int last = -1;
        var r = await ProcessRunner.RunAsync(Path.Combine(dir, "freshclam.exe"), [$"--config-file={Path.Combine(dir, "freshclam.conf")}"], TimeSpan.FromMinutes(20), ct, workDir: dir,
            onOutput: _percent is not { } report ? null : line =>
            {
                if (FreshclamDatabase.Match(line) is { Success: true } m) { db = m.Groups[1].Value; last = -1; }
                else if (FreshclamPercent(line) is { } pct && pct != last) { last = pct; report($" ({db})", pct); }
            });
        if (r.ExitCode is not (0 or 1)) return $"ClamAV: güncellenemedi (freshclam çıkış kodu {r.ExitCode})";
        SaveState(s => s with { ClamAv = _time.GetUtcNow() });
        return r.ExitCode == 0 ? "ClamAV imzaları güncellendi" : "ClamAV imzaları zaten güncel";
    }

    static readonly System.Text.RegularExpressions.Regex FreshclamDatabase = new(@"^(\w+) database available for (?:download|update)");
    static readonly System.Text.RegularExpressions.Regex FreshclamBytes = new(@"([\d.]+)(B|KiB|MiB|GiB)/([\d.]+)(B|KiB|MiB|GiB)");

    /// <summary>Percent from a freshclam progress line such as "Time: 0.2s, ETA: 5m [   ]   14.68KiB/22.36MiB".</summary>
    public static int? FreshclamPercent(string line)
    {
        if (FreshclamBytes.Match(line) is not { Success: true } m) return null;
        static double Bytes(string n, string unit) => double.Parse(n, System.Globalization.CultureInfo.InvariantCulture) *
            unit switch { "KiB" => 1024, "MiB" => 1024 * 1024, "GiB" => 1024 * 1024 * 1024, _ => 1 };
        var total = Bytes(m.Groups[3].Value, m.Groups[4].Value);
        return total <= 0 ? null : (int)Math.Min(100, Bytes(m.Groups[1].Value, m.Groups[2].Value) * 100 / total);
    }

    /// <summary>Downloads <paramref name="url"/> into <paramref name="dst"/>, reporting percent to the first-run status line.</summary>
    async Task DownloadAsync(string url, Stream dst, CancellationToken ct)
    {
        using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();
        var total = resp.Content.Headers.ContentLength ?? 0;
        await using var src = await resp.Content.ReadAsStreamAsync(ct);
        var buf = new byte[81920];
        long done = 0; int last = -1;
        for (int n; (n = await src.ReadAsync(buf, ct)) > 0;)
        {
            await dst.WriteAsync(buf.AsMemory(0, n), ct);
            done += n;
            if (total > 0 && _percent is { } report && (int)(done * 100 / total) is var pct && pct != last) { last = pct; report("", pct); }
        }
    }

    public async Task<string> UpdateYaraAsync(CancellationToken ct)
    {
        var yarac = EngineLocator.YaracExe() ?? throw new InvalidOperationException("yarac64 bulunamadı");
        var ms = new MemoryStream();
        await DownloadAsync(YaraForgeUrl, ms, ct);
        var bytes = ms.ToArray();
        var forge = Path.Combine(p.Rules, "forge");
        var staging = forge + ".new";
        if (Directory.Exists(staging)) Directory.Delete(staging, true);
        using (var z = new ZipArchive(new MemoryStream(bytes)))
            z.ExtractToDirectory(staging);
        var custom = Path.Combine(p.Rules, "custom");
        Directory.CreateDirectory(custom);
        var files = Directory.GetFiles(staging, "*.yar", SearchOption.AllDirectories).Concat(Directory.GetFiles(custom, "*.yar")).ToList();
        if (files.Count == 0) return "YARA: indirilen pakette kural yok";
        try
        {
            await YaraEngine.CompileAsync(yarac, files, EngineFactory.CompiledRulesPath(p), ct);
        }
        catch (InvalidOperationException e)
        {
            Directory.Delete(staging, true);
            return $"YARA: yeni kurallar derlenemedi, eski kurallar korunuyor ({Short(e.Message)})";
        }
        if (Directory.Exists(forge)) Directory.Delete(forge, true);
        // Right after extraction and compiling, another process (indexer, filter driver) can briefly hold a rule file open.
        for (int attempt = 1; ; attempt++)
        {
            try { Directory.Move(staging, forge); break; }
            catch (Exception e) when ((e is IOException or UnauthorizedAccessException) && attempt < 10) { await Task.Delay(300, ct); }
        }
        SaveState(s => s with { Yara = _time.GetUtcNow() });
        return "YARA-Forge kuralları güncellendi";
    }

    static string Short(string s) => s.Length > 160 ? s[..160] + "…" : s;

    public async Task<string> UpdateIntelAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(p.Intel);
        foreach (var (url, file) in new[] { (ThreatIntel.FeodoUrl, ThreatIntel.FeodoFile), (ThreatIntel.EtUrl, ThreatIntel.EtFile), (ThreatIntel.SpamhausUrl, ThreatIntel.SpamhausFile) })
        {
            var text = await http.GetStringAsync(url, ct);
            var target = Path.Combine(p.Intel, file);
            File.WriteAllText(target + ".tmp", text);
            File.Move(target + ".tmp", target, true);
        }
        SaveState(s => s with { Intel = _time.GetUtcNow() });
        return $"IP listeleri güncellendi ({ThreatIntel.Load(p).Count:N0} kayıt)";
    }

    public Task<string> UpdateKvrtAsync(CancellationToken ct) =>
        DownloadSignedAsync(KvrtUrl, "Kaspersky", Path.Combine(p.Engines, "KVRT.exe"), "KVRT", ct);

    // The page embeds JSON {"name":"Windows-KB890830-x64-V5.x.exe","url":"..."}; the url is taken verbatim
    // (in 2026-11 its odd-looking repeated path is the one that actually serves the file).
    static readonly System.Text.RegularExpressions.Regex MsrtLinkRx = new(
        "\"name\":\"Windows-KB890830-x64-V[\\d.]+\\.exe\",\"url\":\"(https://download\\.microsoft\\.com/[^\"]+?\\.exe)\"");

    public static string? FindMsrtLink(string html) => MsrtLinkRx.Match(html) is { Success: true } m ? m.Groups[1].Value : null;

    /// <summary>
    /// The old fwlink now serves the Microsoft Safety Scanner (MSERT), a different tool. The current MSRT link is read
    /// from the download page, and the file must describe itself as the Malicious Software Removal Tool.
    /// </summary>
    public async Task<string> UpdateMsrtAsync(CancellationToken ct)
    {
        var link = FindMsrtLink(await http.GetStringAsync(MsrtPageUrl, ct));
        if (link is null) return "MSRT: indirme sayfasında bağlantı bulunamadı; mevcut sürüm kullanılmaya devam ediyor";
        var target = Path.Combine(p.Engines, Path.GetFileName(link));
        var line = await DownloadSignedAsync(link, "Microsoft", target, "MSRT", ct, IsMsrt);
        if (File.Exists(target) && IsMsrt(target) is null)
            foreach (var old in Directory.GetFiles(p.Engines, "Windows-KB890830-x64*.exe").Where(f => !f.Equals(target, StringComparison.OrdinalIgnoreCase)))
                try { File.Delete(old); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        return line;
    }

    /// <returns>null when the file is MSRT, otherwise the reason.</returns>
    public static string? IsMsrt(string file)
    {
        var d = System.Diagnostics.FileVersionInfo.GetVersionInfo(file).FileDescription ?? "";
        return d.Contains("Malicious Software Removal Tool", StringComparison.OrdinalIgnoreCase) ? null : $"MSRT değil ({(d.Length > 0 ? d : "açıklama yok")})";
    }

    async Task<string> DownloadSignedAsync(string url, string signerMustContain, string target, string label, CancellationToken ct,
        Func<string, string?>? productCheck = null)
    {
        var dir = Path.Combine(Path.GetTempPath(), "vs-dl", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var tmp = Path.Combine(dir, Path.GetFileName(target));
            await using (var dst = File.Create(tmp))
                await DownloadAsync(url, dst, ct);
            var sig = SignatureChecker.Check(tmp);
            if (sig.Status != SignatureStatus.Valid || sig.Signer?.Contains(signerMustContain, StringComparison.OrdinalIgnoreCase) != true)
                return $"{label}: indirilen dosyanın imzası doğrulanamadı ({sig.Status}, {sig.Signer ?? "imzalayan yok"}); kurulmadı";
            if (productCheck?.Invoke(tmp) is { } wrong) return $"{label}: indirilen dosya {wrong}; kurulmadı";
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Move(tmp, target, overwrite: true);
            File.SetLastWriteTimeUtc(target, _time.GetUtcNow().UtcDateTime);
            return $"{label} güncellendi ({sig.Signer})";
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
    }
}
