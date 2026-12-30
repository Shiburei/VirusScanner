using System.Globalization;
using System.Net;
using System.Text;
using VirusScanner.Core.Analysis;

namespace VirusScanner.Core.Reports;

public static class HtmlReport
{
    static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
    static readonly CultureInfo Tr = CultureInfo.GetCultureInfo("tr-TR");

    public static string VerdictText(Verdict v) => FileAnalyzer.VerdictText(v);
    static string VClass(Verdict v) => v switch { Verdict.Malicious => "bad", Verdict.Suspicious => "warn", _ => "ok" };

    const string Css = """
        :root{--bg:#f7f7f8;--fg:#1d1d1f;--card:#fff;--line:#e3e3e6;--muted:#6b6b73;--ok:#1a7f37;--warn:#b25e00;--bad:#c62828}
        @media (prefers-color-scheme:dark){:root{--bg:#141416;--fg:#ececf0;--card:#1e1e22;--line:#2e2e34;--muted:#9a9aa3;--ok:#4ac26b;--warn:#e3a24a;--bad:#ff6b6b}}
        body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px}
        main{max-width:1100px;margin:auto}
        h1{font-size:22px;margin:0 0 4px} h2{font-size:16px;margin:28px 0 8px}
        .muted{color:var(--muted)} .card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px;margin:8px 0}
        table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
        th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-all}
        th{font-weight:600;color:var(--muted)}
        .pill{display:inline-block;padding:1px 8px;border-radius:10px;font-weight:600;font-size:12px;border:1px solid currentColor}
        .ok{color:var(--ok)} .warn{color:var(--warn)} .bad{color:var(--bad)}
        .banner{font-size:18px;font-weight:700;padding:12px 16px;border-radius:8px;border:2px solid currentColor;margin:12px 0}
        code{font-family:Consolas,monospace;font-size:12px}
        """;

    public static string Render(ScanReport r)
    {
        var sb = new StringBuilder();
        var title = r.Kind switch
        {
            ScanKind.File => "Dosya analizi", ScanKind.Network => "Ağ taraması", ScanKind.Quick => "Hızlı tarama",
            ScanKind.Full => "Tam tarama", ScanKind.Flash => "Şimşek tarama", _ => "Özel tarama",
        };
        sb.Append("<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
          .Append($"<title>VirusScanner — {E(title)}</title><style>{Css}</style></head><body><main>");
        sb.Append($"<h1>{E(title)}</h1><div class=\"muted\">{r.StartedAt.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", Tr)} · süre {(r.FinishedAt - r.StartedAt):hh\\:mm\\:ss}");
        if (r.Kind != ScanKind.File && r.Kind != ScanKind.Network)
            sb.Append($" · {r.Stats.FilesScanned:N0} dosya tarandı, {r.Stats.FilesSkipped:N0} atlandı");
        sb.Append("</div>");

        if (r.File is { } f) RenderFile(sb, f);

        var threats = r.Results.Where(x => x.Verdict != Verdict.Clean).OrderByDescending(x => x.Verdict).ToList();
        if (r.Kind != ScanKind.File)
        {
            if (ScanHistory.Unfinished(r) is { } warning) sb.Append($"<div class=\"card warn\">{E(warning)}</div>");
            sb.Append($"<h2>Tehditler ({threats.Count})</h2>");
            if (threats.Count == 0) sb.Append("<div class=\"card ok\">Tehdit bulunmadı.</div>");
            else ResultsTable(sb, threats);
        }

        if (r.EngineRuns.Count > 0)
        {
            sb.Append("<h2>Motorlar</h2><table><tr><th>Motor</th><th>Durum</th><th>Tespit</th><th>Not</th></tr>");
            foreach (var e in r.EngineRuns)
                sb.Append($"<tr><td>{E(e.Engine)}</td><td>{E(Labels.Text(e.Status))}</td><td>{e.Detections.Count}</td><td>{E(e.Error ?? e.LogPath)}</td></tr>");
            sb.Append("</table>");
        }

        if (r.Network.Count > 0)
        {
            sb.Append("<h2>Ağ bulguları</h2><table><tr><th>Önem</th><th>Kategori</th><th>Bulgu</th><th>Ayrıntı</th></tr>");
            foreach (var n in r.Network.OrderByDescending(n => n.Severity))
            {
                var c = n.Severity switch { FindingSeverity.Danger => "bad", FindingSeverity.Warning => "warn", _ => "muted" };
                var t = n.Severity switch { FindingSeverity.Danger => "Tehlikeli", FindingSeverity.Warning => "Uyarı", _ => "Bilgi" };
                sb.Append($"<tr><td class=\"{c}\">{t}</td><td>{E(n.Category)}</td><td>{E(n.Title)}</td><td>{E(n.Detail)}</td></tr>");
            }
            sb.Append("</table>");
        }

        if (r.Persistence.Count > 0)
        {
            sb.Append($"<h2>Başlangıçta çalışanlar ({r.Persistence.Count})</h2><table><tr><th>Tür</th><th>Ad</th><th>Komut</th><th>İmza</th></tr>");
            foreach (var p in r.Persistence.OrderBy(p => p.Signature?.Status == SignatureStatus.Valid).ThenBy(p => p.Kind))
            {
                var sig = p.Signature is null ? "—" : p.Signature.Status == SignatureStatus.Valid ? $"✓ {p.Signature.Signer}" : Labels.Text(p.Signature.Status);
                sb.Append($"<tr><td>{E(Labels.Text(p.Kind))}</td><td>{E(p.DisplayName)}<div class=\"muted\"><code>{E(p.Location)}</code></div></td><td><code>{E(p.Command)}</code></td><td>{E(sig)}</td></tr>");
            }
            sb.Append("</table>");
        }

        if (r.Unreadable.Count > 0)
        {
            sb.Append($"<h2>Taranamayanlar ({r.Unreadable.Count})</h2><div class=\"card\">");
            foreach (var u in r.Unreadable.Take(500)) sb.Append($"<div><code>{E(u)}</code></div>");
            if (r.Unreadable.Count > 500) sb.Append($"<div class=\"muted\">… ve {r.Unreadable.Count - 500} tane daha</div>");
            sb.Append("</div>");
        }
        sb.Append("</main></body></html>");
        return sb.ToString();
    }

    static void ResultsTable(StringBuilder sb, IEnumerable<TargetResult> rows)
    {
        sb.Append("<table><tr><th>Dosya</th><th>Karar</th><th>Gerekçe</th></tr>");
        foreach (var t in rows)
            sb.Append($"<tr><td><code>{E(t.Path)}</code></td><td><span class=\"pill {VClass(t.Verdict)}\">{VerdictText(t.Verdict)}</span></td><td>{string.Join("<br>", t.Reasons.Select(E))}</td></tr>");
        sb.Append("</table>");
    }

    static void RenderFile(StringBuilder sb, FileReport f)
    {
        sb.Append($"<div class=\"banner {(f.IsIncomplete ? "warn" : VClass(f.Verdict))}\">{FileAnalyzer.VerdictText(f)}</div><div class=\"card\">{string.Join("<br>", f.Reasons.Select(E))}</div>");
        var x = f.Facts;
        sb.Append("<h2>Genel</h2><table>")
          .Append($"<tr><th>Dosya</th><td><code>{E(x.Path)}</code></td></tr><tr><th>Boyut</th><td>{x.Size:N0} bayt</td></tr>")
          .Append($"<tr><th>Gerçek tür</th><td>{E(x.DetectedType)}{(x.ExtensionMismatch ? $" <span class=\"bad\">⚠ {E(x.MismatchReason)}</span>" : "")}</td></tr>")
          .Append($"<tr><th>MD5</th><td><code>{x.Md5}</code></td></tr><tr><th>SHA1</th><td><code>{x.Sha1}</code></td></tr><tr><th>SHA256</th><td><code>{x.Sha256}</code></td></tr></table>");

        if (f.Signature is { } s)
            sb.Append($"<h2>İmza</h2><div class=\"card\">{E(Labels.Text(s.Status))}{(s.CatalogSigned ? " (katalog)" : "")} — {E(s.Signer ?? "imzalayan yok")}</div>");

        if (f.Pe is { } pe)
        {
            sb.Append($"<h2>Çalıştırılabilir dosya (PE)</h2><div class=\"card\">{(pe.Is64 ? "64-bit" : "32-bit")} {(pe.IsDll ? "DLL" : "EXE")}{(pe.IsDotNet ? " · .NET" : "")} · derlenme {pe.CompiledAt?.ToString("dd.MM.yyyy", Tr) ?? "?"} · imphash <code>{E(pe.ImpHash)}</code></div>");
            foreach (var kv in pe.VersionInfo) sb.Append($"<div class=\"muted\">{E(kv.Key)}: {E(kv.Value)}</div>");
            sb.Append("<table><tr><th>Bölüm</th><th>Boyut</th><th>Entropi</th><th>Çalıştırılabilir</th></tr>");
            foreach (var sec in pe.Sections)
                sb.Append($"<tr><td>{E(sec.Name)}</td><td>{sec.RawSize:N0}</td><td class=\"{(sec.Entropy >= Heuristics.HighEntropy ? "warn" : "")}\">{sec.Entropy:0.00}</td><td>{(sec.Executable ? "evet" : "")}</td></tr>");
            sb.Append("</table>");
            if (pe.SuspiciousImports.Count > 0) sb.Append($"<div class=\"card warn\">Şüpheli API'ler: {E(string.Join(", ", pe.SuspiciousImports))}</div>");
        }

        if (x.Urls.Count + x.Ips.Count + x.RegistryPaths.Count > 0)
        {
            sb.Append("<h2>Dosya içindeki metinler</h2><div class=\"card\">");
            foreach (var u in x.Urls) sb.Append($"<div>URL: <code>{E(u)}</code></div>");
            foreach (var i in x.Ips) sb.Append($"<div>IP: <code>{E(i)}</code></div>");
            foreach (var g in x.RegistryPaths) sb.Append($"<div>Kayıt defteri: <code>{E(g)}</code></div>");
            sb.Append("</div>");
        }

        if (f.Container is { } c)
        {
            sb.Append("<h2>Arşiv / Office / PDF</h2><div class=\"card\">");
            if (c.Entries.Count > 0) sb.Append($"{c.Entries.Count} giriş{(c.HasEncryptedEntries ? ", şifreli girişler var" : "")}<br>");
            if (c.HasMacros) sb.Append("<span class=\"warn\">Makro içeriyor</span><br>");
            if (c.PdfJavaScript + c.PdfAutoAction + c.PdfLaunch + c.PdfEmbeddedFiles > 0)
                sb.Append($"PDF: JavaScript {c.PdfJavaScript}, otomatik eylem {c.PdfAutoAction}, Launch {c.PdfLaunch}, gömülü dosya {c.PdfEmbeddedFiles}");
            sb.Append("</div>");
            if (f.InnerFiles.Count > 0) ResultsTable(sb, f.InnerFiles);
        }

        sb.Append("<h2>Motorlar</h2><table><tr><th>Motor</th><th>Sonuç</th></tr>");
        foreach (var e in f.Engines)
            sb.Append($"<tr><td>{E(e.Engine)}</td><td>{(e.Status != EngineStatus.Ok ? E(e.Error ?? Labels.Text(e.Status)) : e.Detections.Count == 0 ? (e.Error is { } note ? E(note) : "<span class=\"ok\">temiz</span>") : $"<span class=\"bad\">{E(string.Join(", ", e.Detections.Select(d => d.ThreatName)))}</span>")}</td></tr>");
        sb.Append("</table>");

        if (f.Vt is { } vt)
        {
            sb.Append("<h2>VirusTotal</h2>");
            if (vt.Status == VtStatus.Found)
            {
                sb.Append($"<div class=\"card {(vt.Malicious >= 5 ? "bad" : vt.Malicious > 0 ? "warn" : "ok")}\"><b>{vt.Malicious}/{vt.Total}</b> motor zararlı dedi · <a href=\"{E(vt.Permalink)}\">VirusTotal'da aç</a></div>");
                sb.Append("<table><tr><th>Motor</th><th>Kategori</th><th>Sonuç</th></tr>");
                foreach (var en in vt.Engines.OrderBy(en => en.Category is "malicious" or "suspicious" ? 0 : 1).ThenBy(en => en.Engine))
                    sb.Append($"<tr><td>{E(en.Engine)}</td><td class=\"{(en.Category == "malicious" ? "bad" : en.Category == "suspicious" ? "warn" : "muted")}\">{E(en.Category)}</td><td>{E(en.Result)}</td></tr>");
                sb.Append("</table>");
            }
            else sb.Append($"<div class=\"card muted\">{(vt.Status == VtStatus.NotFound ? "VirusTotal bu dosyayı tanımıyor." : E(vt.Error))}</div>");
        }
    }
}
