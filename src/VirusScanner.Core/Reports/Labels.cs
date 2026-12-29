namespace VirusScanner.Core.Reports;

/// <summary>Turkish, user-facing names; the enum names themselves stay in the JSON reports.</summary>
public static class Labels
{
    public static string Text(object? value) => value switch
    {
        PersistenceKind.RunKey => "Başlangıç kaydı",
        PersistenceKind.Service => "Servis",
        PersistenceKind.ScheduledTask => "Zamanlanmış görev",
        PersistenceKind.StartupFolder => "Başlangıç klasörü",
        PersistenceKind.Wmi => "WMI olayı",
        PersistenceKind.Winlogon => "Oturum açma",
        PersistenceKind.Ifeo => "Program yönlendirme",
        PersistenceKind.BrowserExtension => "Tarayıcı eklentisi",
        SignatureStatus.Valid => "Geçerli",
        SignatureStatus.Unsigned => "İmzasız",
        SignatureStatus.Invalid => "Geçersiz",
        SignatureStatus.Revoked => "İptal edilmiş",
        EngineStatus.Ok => "Tamamlandı",
        EngineStatus.Skipped => "Atlandı",
        EngineStatus.Failed => "Hata",
        EngineStatus.TimedOut => "Zaman aşımı",
        _ => value?.ToString() ?? "",
    };

    /// <summary>Why a file is listed, in a few words; findings with the same cause are mostly handled together.</summary>
    public static string Cause(TargetResult r) =>
        r.Detections.Any(d => d.IsDefinitive) ? "Antivirüs tespiti"
        : r.Vt is { Status: VtStatus.Found, Malicious: > 0 } ? "VirusTotal'da zararlı diyen motor var"
        : r.Detections.Count > 0 ? "YARA kuralına benziyor"
        : r.Heuristics.Any(h => h.Code == "AUTOSTART_TEMP_UNSIGNED") ? "İmzasız ve Temp/AppData'dan başlıyor"
        : r.Heuristics.Any(h => h.Code == "EXT_MISMATCH") ? "Uzantısı içeriğiyle uyuşmuyor"
        : "Şüpheli dosya yapısı";
}
