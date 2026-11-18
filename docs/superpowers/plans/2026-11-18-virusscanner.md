# VirusScanner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** VirusTotal tarzı tek dosya analizi + KVRT/MSRT tarzı sistem ve ağ taraması yapan, yönetici olarak çalışan, Türkçe arayüzlü tek bir `VirusScanner.exe`.

**Architecture:** Tüm mantık WPF'ten bağımsız `VirusScanner.Core` kütüphanesinde; tespit gerçek motorlara (ClamAV `clamd` INSTREAM, `yara64.exe`, MSRT/AdwCleaner/HitmanPro/KVRT CLI, VirusTotal API v3) yaptırılır, Core sonuçları `VerdictEngine` ile tek karara indirger. `VirusScanner.App` (WPF, CommunityToolkit.Mvvm) sadece Core'u çağırır. Her milestone sonunda çalışan bir exe yayımlanır.

**Tech Stack:** .NET 10 (`net10.0-windows`), WPF + Fluent tema (`ThemeMode="System"`), CommunityToolkit.Mvvm, PeNet, System.Management, System.Security.Cryptography.ProtectedData, xunit.v3.

**Spec:** `docs/superpowers/specs/2026-11-18-virusscanner-design.md` (S1–S24 numaraları bu plandan referans verilir).

## Global Constraints

- Arayüz ve rapor metinleri Türkçe; kod, tanımlayıcılar ve log anahtarları İngilizce.
- `app.manifest`: `requestedExecutionLevel level="requireAdministrator"`.
- Arka planda hiçbir şey kalmaz: `clamd` sadece tarama süresince çalışır, zamanlanmış görev/servis oluşturulmaz (S7).
- Otomatik silme yok; her silme/kaldırma/süreç sonlandırma kullanıcı onayıyla (S4, S19, S22).
- VirusTotal'a dosya **yükleme** sadece kullanıcı onayıyla; varsayılan sadece SHA256 sorgusu (S2).
- Uygulama kökü = exe'nin klasörü (`AppContext.BaseDirectory`); alt klasörler `engines\`, `rules\`, `quarantine\`, `reports\`, `data\` (ayarlar, durum, istihbarat listeleri, loglar).
- Dış tarayıcılar exe'ye gömülmez, `engines\`'ten çalıştırılır (S8).
- Eşikler: VT ≥ 5 → Zararlı, VT 1–4 → Şüpheli; sezgisel eşik 3 puan; 200 MB üstü dosya sadece hash; KVRT 7 gün, MSRT 35 gün, genel güncelleme 24 saat.
- Kritik süreçler asla sonlandırılmaz: `System, Registry, smss, csrss, wininit, winlogon, services, lsass, LsaIso, svchost, dwm, fontdrvhost, MemCompression`, PID 0/4 ve kendi PID'i.
- Yayın: `dotnet publish src/VirusScanner.App -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o publish` ardından `publish\VirusScanner.exe` → kök `VirusScanner\VirusScanner.exe`.
- Testler yönetici olmadan çalışır; yönetici gerektirenler `Assert.Skip` ile atlanır ve `[Trait("Category","Admin")]` taşır. Dış araç gerektirenler `[Trait("Category","Integration")]`.
- EICAR dosyası depoya konmaz; testler çalışma anında `TestUtil.WriteEicar(dir)` ile üretir (68 bayt: `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`).

## Review Focus

1. **Türkçe karakterli / boşluklu yollar** (`C:\Users\Bora\Şüpheli Klasör ğüı\a.exe`): ClamAV, YARA ve rapor bu dosyayı doğru adla göstermeli. → Task 4 ve Task 5'e test eklendi.
2. **Okunamayan / kilitli dosyalar** (`pagefile.sys`, açık bir dosya, erişim reddi): tarama çökmez, dosya raporda "taranamadı" listesine girer. → Task 9 testi.
3. **VirusTotal kullanılamıyor** (internet yok, 401 geçersiz anahtar, 429 kota): analiz yine tamamlanır, VT bölümü nedeniyle birlikte "kullanılamadı" der. → Task 6 testleri.
4. **Dış araç yok veya takılıyor** (KVRT indirilmemiş, MSRT hiç bitmiyor): motor `Skipped`/`TimedOut` olarak raporlanır, süreç öldürülür, tarama devam eder. → Task 11 `ProcessRunner` zaman aşımı testi.
5. **Karantinadan geri yüklerken orijinal yolda yeni dosya var**: üzerine yazılmaz, `ad (geri yüklendi).uzantı` olarak yazılır. → Task 12 testi.

---

## Dosya Yapısı

```
VirusScanner\
  VirusScanner.exe            (yayın çıktısı, git'e girmez)
  engines\ rules\ quarantine\ reports\ data\   (çalışma verisi, git'e girmez)
  docs\superpowers\...
  src\VirusScanner.sln
  src\VirusScanner.Core\
    Models.cs                 tüm paylaşılan record/enum'lar
    AppPaths.cs  JsonStore.cs  VerdictEngine.cs  ProcessRunner.cs  PauseGate.cs
    Analysis\  FileFacts.cs  SignatureChecker.cs  PeAnalyzer.cs  ContainerInspector.cs  Heuristics.cs  FileAnalyzer.cs
    Engines\   EngineLocator.cs  ClamAvEngine.cs  YaraEngine.cs  ExternalScanners.cs  ExternalParsers.cs
    VirusTotal\ VtClient.cs  ApiKeyStore.cs
    Scanning\  ScanTargets.cs  Exclusions.cs  SystemScanner.cs
    Persistence\ PersistenceCollector.cs  CommandLineParser.cs  ProcessCollector.cs
    Remediation\ Quarantine.cs  ProcessKiller.cs  PersistenceRemover.cs
    Network\   ConnectionTable.cs  ThreatIntel.cs  HijackChecks.cs  WifiSecurity.cs  LanScanner.cs  NetworkScanner.cs
    Reports\   ReportStore.cs  HtmlReport.cs  ReportDiff.cs
    System\    RealtimeProtectionCheck.cs  UpdateService.cs  ContextMenu.cs
  src\VirusScanner.App\  App.xaml  MainWindow.xaml  app.manifest  Pages\*.xaml  ViewModels\*.cs
  src\VirusScanner.Core.Tests\  <Core dosya adı>Tests.cs, TestUtil.cs, Fixtures\
```

## Paylaşılan Modeller (Task 1'de `Models.cs`)

```csharp
public enum Verdict { Clean, Suspicious, Malicious }
public enum ScanKind { Quick, Full, Custom, File, Network }
public enum EngineStatus { Ok, Skipped, Failed, TimedOut }
public enum SignatureStatus { Valid, Unsigned, Invalid, Revoked }

public sealed record Detection(string Engine, string Target, string ThreatName, bool IsDefinitive); // YARA = false, AV motorları = true
public sealed record HeuristicHit(string Code, int Points, string Description);
public sealed record SignatureInfo(SignatureStatus Status, string? Signer, string? Thumbprint, bool CatalogSigned);
public sealed record VtEngineResult(string Engine, string Category, string? Result);
public enum VtStatus { Found, NotFound, Unavailable, Disabled }
public sealed record VtResult(VtStatus Status, int Malicious, int Suspicious, int Total,
    IReadOnlyList<VtEngineResult> Engines, string? Permalink, string? Error);
public sealed record EngineRun(string Engine, EngineStatus Status, IReadOnlyList<Detection> Detections, string? LogPath, string? Error);
public sealed record TargetResult(string Path, string? Sha256, Verdict Verdict, IReadOnlyList<string> Reasons,
    IReadOnlyList<Detection> Detections, IReadOnlyList<HeuristicHit> Heuristics, VtResult? Vt);
public enum PersistenceKind { RunKey, Service, ScheduledTask, StartupFolder, Wmi, Winlogon, Ifeo, BrowserExtension }
public sealed record PersistenceEntry(PersistenceKind Kind, string Location, string Name, string Command,
    string? ImagePath, SignatureInfo? Signature) { public string Key => $"{Kind}|{Location}|{Name}"; }
public enum FindingSeverity { Info, Warning, Danger }
public sealed record NetworkFinding(string Category, FindingSeverity Severity, string Title, string Detail);
public sealed record ScanStats(int FilesScanned, int FilesSkipped, int CleanCount);
public sealed record ScanReport(Guid Id, ScanKind Kind, DateTimeOffset StartedAt, DateTimeOffset FinishedAt,
    IReadOnlyList<TargetResult> Results,            // sadece Clean olmayanlar
    IReadOnlyList<EngineRun> EngineRuns,
    IReadOnlyList<PersistenceEntry> Persistence,
    IReadOnlyList<NetworkFinding> Network,
    IReadOnlyList<string> Unreadable,               // "yol: neden"
    ScanStats Stats);

// Sonraki task'ların birbirine bağlandığı arayüzler (sıralama bağımlılığı olmasın diye burada):
public interface IFileEngine { string Name { get; }
    Task<IReadOnlyList<Detection>> ScanFilesAsync(IReadOnlyList<string> paths, CancellationToken ct); }
public interface IVtLookup { Task<VtResult> LookupAsync(string sha256, CancellationToken ct); }
public interface ISystemScanner { string Name { get; } bool IsAvailable(AppPaths p);
    Task<EngineRun> RunAsync(AppPaths p, ScanKind kind, CancellationToken ct); }
```
Task 3c, `ScanReport`'un sonuna `FileReport? File = null` parametresini ekler (`FileReport` orada tanımlanır; sadece `ScanKind.File` için dolu).

---

## Milestone 1 — Çekirdek + Tek Dosya Analizi (sonunda kullanılabilir exe)

### Task 1: Çözüm iskeleti, modeller, yollar, JSON deposu

**Files:**
- Create: `src/VirusScanner.sln`, `src/VirusScanner.Core/VirusScanner.Core.csproj`, `src/VirusScanner.Core/Models.cs`, `AppPaths.cs`, `JsonStore.cs`, `src/VirusScanner.Core.Tests/VirusScanner.Core.Tests.csproj`, `TestUtil.cs`, `AppPathsTests.cs`, `JsonStoreTests.cs`, `.gitignore`
- App projesi Task 8'de.

**Interfaces:**
- Produces: `Models.cs` (yukarıdaki blok); `AppPaths(string root)` özellikleri `Root, Engines, Rules, Quarantine, Reports, Data, Logs (=Data\logs), Intel (=Data\intel)` ve `EnsureCreated()`; `AppPaths.Default` = `new AppPaths(AppContext.BaseDirectory)`; `JsonStore.Load<T>(string path, Func<T> fallback)`, `JsonStore.Save<T>(string path, T value)` (önce `.tmp`'ye yazar, sonra `File.Move(overwrite:true)`); `TestUtil.TempDir()` (IDisposable, siler), `TestUtil.WriteEicar(string dir, string name = "eicar.com") -> string`.

- [ ] **Step 1:** `git init` (kökte), `.gitignore`: `bin/ obj/ publish/ /VirusScanner.exe /engines/ /rules/ /quarantine/ /reports/ /data/`.
- [ ] **Step 2:** `dotnet new sln`, `classlib` (Core, `net10.0-windows`, `<Nullable>enable</Nullable>`), xunit.v3 test projesi, referanslar.
- [ ] **Step 3: Failing tests**
  - `AppPaths_Subfolders_UnderRoot`: `new AppPaths(tmp).Quarantine == Path.Combine(tmp,"quarantine")`, `.Intel == Path.Combine(tmp,"data","intel")`.
  - `EnsureCreated_CreatesAllFolders`: 7 klasörün hepsi var.
  - `JsonStore_RoundTrip`: `Save` sonra `Load` aynı record'u döner.
  - `JsonStore_MissingOrCorrupt_ReturnsFallback`: olmayan dosya ve `"{bozuk"` içerikli dosya için fallback döner.
- [ ] **Step 4:** `dotnet test src/VirusScanner.sln` → FAIL (tipler yok).
- [ ] **Step 5:** `Models.cs`, `AppPaths.cs`, `JsonStore.cs`, `TestUtil.cs` yaz.
- [ ] **Step 6:** `dotnet test src/VirusScanner.sln` → PASS.
- [ ] **Step 7:** Commit `feat: solution skeleton, models, paths, json store`.

### Task 2: VerdictEngine

**Files:** Create `src/VirusScanner.Core/VerdictEngine.cs`, test `VerdictEngineTests.cs`

**Interfaces:**
- Produces: `static (Verdict Verdict, IReadOnlyList<string> Reasons) VerdictEngine.Evaluate(IReadOnlyList<Detection> detections, VtResult? vt, IReadOnlyList<HeuristicHit> heuristics, SignatureInfo? signature)`; `const int HeuristicThreshold = 3; const int SignedDiscount = 2;`

Kurallar (sırayla, tüm geçerli gerekçeler toplanır, en yüksek karar kazanır):
1. `IsDefinitive` tespit → Malicious, gerekçe `"{Engine}: {ThreatName}"`.
2. `vt.Status==Found && vt.Malicious >= 5` → Malicious, `"VirusTotal: {Malicious}/{Total} motor zararlı dedi"`; `1..4` → Suspicious, aynı metin.
3. YARA (`!IsDefinitive`) → Suspicious, `"YARA kuralı: {ThreatName}"`.
4. `score = max(0, sum(Points) - (signature?.Status==Valid ? 2 : 0))`; `score >= 3` → Suspicious, `"Sezgisel puan {score} (eşik 3): {Description'lar virgülle}"`.
5. Hiçbiri yoksa Clean, gerekçe `"Hiçbir motor veya sezgisel kontrol tehdit bulmadı"`.

- [ ] **Step 1: Failing tests**
  - `Definitive_Detection_IsMalicious` (ClamAV `Eicar-Test-Signature` → Malicious, reasons içerir `"ClamAV: Eicar-Test-Signature"`).
  - `Vt_Five_IsMalicious`, `Vt_Four_IsSuspicious`, `Vt_Zero_IsClean`.
  - `Yara_Only_IsSuspicious`.
  - `Heuristics_Three_Unsigned_IsSuspicious` (1+1+1, imza Unsigned).
  - `Heuristics_Three_ValidSigned_IsClean` (3−2=1).
  - `Malicious_Wins_And_AllReasonsKept` (ClamAV + YARA + VT 2 → Malicious, 3 gerekçe).
  - `Vt_Unavailable_IsIgnored` (Status Unavailable, Malicious 0 → kararı etkilemez).
- [ ] **Step 2:** `dotnet test --filter FullyQualifiedName~VerdictEngineTests` → FAIL.
- [ ] **Step 3:** Uygula.
- [ ] **Step 4:** Aynı komut → PASS.
- [ ] **Step 5:** Commit `feat: verdict engine`.

### Task 3a: FileFacts — hash, gerçek tür, uzantı uyuşmazlığı, strings

**Files:** Create `Analysis/FileFacts.cs`, test `FileFactsTests.cs`

**Interfaces:**
- Produces:
  - `sealed record FileFacts(string Path, long Size, string Md5, string Sha1, string Sha256, string DetectedType, bool ExtensionMismatch, string? MismatchReason, IReadOnlyList<string> Urls, IReadOnlyList<string> Ips, IReadOnlyList<string> RegistryPaths)`
  - `static FileFacts FileFacts.Compute(string path, bool extractStrings = true)`
  - `static (string Md5, string Sha1, string Sha256) FileFacts.Hash(Stream s)` (tek geçiş, `IncrementalHash`)
  - `static string FileFacts.DetectType(ReadOnlySpan<byte> head, Func<IReadOnlyList<string>>? zipEntryNames = null)`

Tür tablosu (magic): `MZ`→`pe`; `PK\x03\x04`→`zip`, giriş `[Content_Types].xml` + `word/`→`docx`, `xl/`→`xlsx`, `ppt/`→`pptx`; `D0 CF 11 E0 A1 B1 1A E1`→`ole`; `%PDF`→`pdf`; `7z BC AF 27 1C`→`7z`; `Rar!`→`rar`; `7F ELF`→`elf`; `89 PNG`→`png`; `FF D8 FF`→`jpeg`; `GIF8`→`gif`; `4C 00 00 00 01 14 02 00`→`lnk`; `#!`→`script`; diğer→`unknown`.
Uyuşmazlık: (a) tür `pe` ama uzantı `{.exe .dll .sys .scr .com .cpl .ocx .drv .efi .mui .ax}` dışında; (b) ad `\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|mp[34]|zip)\.(exe|scr|com|bat|cmd|js|jse|vbs|vbe|hta|ps1|lnk)$` (büyük/küçük harf duyarsız); (c) adda U+202E. Strings: ilk 20 MB, ASCII ve UTF-16LE ≥ 5 karakter; URL `https?://[^\s"'<>]{4,200}`; IPv4 geçerli oktetler, `0.*`, `127.*`, `255.255.255.255` hariç; kayıt yolu `^(HKEY_|HKLM\\|HKCU\\)` ile başlayan ya da `\CurrentVersion\Run` içeren; her liste en fazla 100, tekil.

- [ ] **Step 1: Failing tests**
  - `Hash_Eicar_KnownSha256` → `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`.
  - `DetectType_PeWithPdfExtension_Mismatch` (`MZ` + rastgele bayt, `fatura.pdf` → `ExtensionMismatch`, neden içerir "pdf").
  - `DoubleExtension_Mismatch` (`fatura.pdf.exe`), `Rlo_Mismatch` (`"abc\u202Efdp.exe"`).
  - `RealExe_NoMismatch` (`C:\Windows\System32\cmd.exe` → `pe`, false).
  - `Strings_ExtractsUrlIpRegistry` (ASCII + UTF-16LE gömülü `http://evil.example/x`, `45.33.12.9`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`; `127.0.0.1` listede yok).
  - `Docx_Detected` (`System.IO.Compression` ile minimal `[Content_Types].xml` + `word/document.xml` zip → `docx`).
- [ ] **Step 2:** Run `--filter FullyQualifiedName~FileFactsTests` → FAIL.
- [ ] **Step 3:** Uygula.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: file facts`.

### Task 3b: SignatureChecker + PeAnalyzer

**Files:** Create `Analysis/SignatureChecker.cs`, `Analysis/PeAnalyzer.cs`, tests `SignatureCheckerTests.cs`, `PeAnalyzerTests.cs`. NuGet: `PeNet`.

**Interfaces:**
- Produces:
  - `static SignatureInfo SignatureChecker.Check(string path)` — `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, `WTD_REVOKE_WHOLECHAIN`, UI yok); gömülü imza yoksa **katalog** yolu (`CryptCATAdminAcquireContext2` + `CryptCATAdminCalcHashFromFileHandle2` SHA256 + `CryptCATAdminEnumCatalogFromHash`, sonra katalog dosyasıyla `WinVerifyTrust` `WTD_CHOICE_CATALOG`) → `CatalogSigned=true`. `CERT_E_REVOKED` → `Revoked`; diğer hata → `Invalid`; `TRUST_E_NOSIGNATURE` ve katalogda yok → `Unsigned`. Signer: `X509Certificate.CreateFromSignedFile` (katalogda katalog dosyasından) `Subject`'in `CN=` değeri.
  - `sealed record PeSection(string Name, long RawSize, double Entropy, bool Executable)`
  - `sealed record PeInfo(bool Is64, bool IsDll, bool IsDotNet, DateTimeOffset? CompiledAt, string? ImpHash, IReadOnlyList<PeSection> Sections, IReadOnlyList<string> Imports /* "dll!func" */, IReadOnlyList<string> SuspiciousImports, IReadOnlyDictionary<string,string> VersionInfo)`
  - `static PeInfo? PeAnalyzer.Analyze(string path)` (PE değilse veya parse hatasında null)
  - `static double PeAnalyzer.Entropy(ReadOnlySpan<byte> data)` (Shannon, 0–8)
  - `static readonly IReadOnlySet<string> PeAnalyzer.SuspiciousApis` = `VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, NtUnmapViewOfSection, ZwUnmapViewOfSection, SetWindowsHookExA, SetWindowsHookExW, GetAsyncKeyState, URLDownloadToFileA, URLDownloadToFileW, QueueUserAPC, SetThreadContext`

- [ ] **Step 1: Failing tests**
  - `Cmd_IsValid_Microsoft` (`C:\Windows\System32\cmd.exe` → Valid, Signer içerir "Microsoft").
  - `CatalogSignedFile_IsValid` (gömülü imzası olmayan bir System32 dosyası: test, `System32\*.dll` içinde `X509Certificate.CreateFromSignedFile` hata veren ilk dosyayı bulur → Valid ve `CatalogSigned==true`).
  - `RandomFile_IsUnsigned` (rastgele baytlı `.exe`).
  - `TamperedSignedCopy_IsInvalid` (`cmd.exe` temp'e kopyalanır, imza alanı dışında 1 bayt değiştirilir → Invalid).
  - `Entropy_Zeros_IsZero`, `Entropy_Random_Above7_9` (1 MB `RandomNumberGenerator`).
  - `Analyze_Cmd_HasSectionsImportsImphash` (`.text` var, ImpHash 32 hex, Imports boş değil, Is64 true).
  - `Analyze_NonPe_ReturnsNull`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: authenticode (embedded + catalog) and PE analysis`.

### Task 3c: ContainerInspector, Heuristics, FileAnalyzer

**Files:** Create `Analysis/ContainerInspector.cs`, `Analysis/Heuristics.cs`, `Analysis/FileAnalyzer.cs`; modify `Models.cs` (`ScanReport`'a `FileReport? File = null`); tests `ContainerInspectorTests.cs`, `HeuristicsTests.cs` (FileAnalyzer testleri motorlar hazır olunca Task 5 Step 5'te).

**Interfaces:**
- Consumes: Task 3a/3b tipleri, `IFileEngine` ve `IVtLookup` (Models.cs).
- Produces:
  - `sealed record ArchiveEntry(string Name, long Size, bool Encrypted)`
  - `sealed record ContainerInfo(IReadOnlyList<ArchiveEntry> Entries, bool HasEncryptedEntries, bool HasMacros, int PdfJavaScript, int PdfAutoAction, int PdfLaunch, int PdfEmbeddedFiles)`
  - `static ContainerInfo? ContainerInspector.Inspect(string path, string detectedType)` — `zip/docx/xlsx/pptx`: `ZipArchive` ile listele; ZIP genel bayrak bit 0 → şifreli; giriş adı `vbaProject.bin` ile bitiyorsa makro. `ole`: dosyada UTF-16LE `"_VBA_PROJECT"` bayt araması → makro (shortcut: OLE ayrıştırması yok, gizlenmiş makroyu kaçırabilir; gerekirse OpenMcdf). `pdf`: ham baytta `/JavaScript`+`/JS`, `/OpenAction`+`/AA`, `/Launch`, `/EmbeddedFile` sayıları (shortcut: `#4A` hex-kaçışlı adları görmez). Diğer türler null.
  - `static IReadOnlyList<string> ContainerInspector.ExtractForScan(string zipPath, string destDir, long maxEntryBytes = 50_000_000)` — derinlik 1, şifreli girişleri atlar, dosya adını `Path.GetFileName` ile temizler (zip-slip yok).
  - `static IReadOnlyList<HeuristicHit> Heuristics.ForFile(FileFacts f, PeInfo? pe, SignatureInfo? sig, ContainerInfo? c)` ve `static HeuristicHit? Heuristics.ForAutostart(PersistenceEntry e)`.
  - `sealed record FileReport(FileFacts Facts, SignatureInfo? Signature, PeInfo? Pe, ContainerInfo? Container, IReadOnlyList<TargetResult> InnerFiles, IReadOnlyList<EngineRun> Engines, IReadOnlyList<HeuristicHit> Heuristics, VtResult? Vt, Verdict Verdict, IReadOnlyList<string> Reasons)`
  - `sealed class FileAnalyzer(IReadOnlyList<IFileEngine> engines, IVtLookup? vt)` → `Task<FileReport> AnalyzeAsync(string path, CancellationToken ct)` — sırası: Facts → Signature (sadece `pe`, `msi`/`ole` değil) → Pe → Container → motorlar (dosya + çıkarılan iç dosyalar; iç dosyalar `InnerFiles` olarak kendi kararlarıyla) → `vt?.LookupAsync(sha256)` → `Heuristics.ForFile` → `VerdictEngine.Evaluate` (iç dosyalardan biri Malicious/Suspicious ise üst dosyaya `"Arşiv içinde: {ad} ({karar})"` gerekçesi ve en az o karar).

Puan tablosu (S21): `UNSIGNED_PE` +1 (pe ve Status ≠ Valid); `HIGH_ENTROPY` +1 (çalıştırılabilir bölüm entropisi ≥ 7.2); `SUSPICIOUS_IMPORTS` +1 (≥ 2 şüpheli API); `EXT_MISMATCH` +3; `AUTOSTART_TEMP_UNSIGNED` +3 (`ImagePath` `%TEMP%`, `C:\Windows\Temp`, herhangi bir `\AppData\` veya `C:\ProgramData\` altında ve imza ≠ Valid); `OFFICE_MACRO` +1; `PDF_ACTIVE` +2 (JS ve (AutoAction veya Launch)), sadece JS +1; `ENCRYPTED_ARCHIVE` +1. Açıklamalar Türkçe ("imzasız", "yüksek entropi", "şüpheli API: X, Y", "uzantı uyuşmazlığı: …", "Temp/AppData'dan başlangıçta çalışan imzasız dosya", "Office makrosu", "PDF otomatik çalışan JavaScript", "şifreli arşiv").

- [ ] **Step 1: Failing tests**
  - `Zip_ListsEntries_DetectsEncrypted` (giriş bayrağı elle 1 yapılmış zip → `HasEncryptedEntries`).
  - `Docm_HasMacros` (`word/vbaProject.bin` girişi), `Ole_HasMacros` (UTF-16LE `_VBA_PROJECT` içeren `.doc` sahte dosya).
  - `Pdf_CountsActiveContent` (`/OpenAction` + `/JavaScript` içeren minimal PDF metni → 1 ve 1).
  - `ExtractForScan_BlocksZipSlip` (`../../evil.exe` girişi → `destDir` dışına yazmaz).
  - `Heuristics_UnsignedHighEntropySuspiciousImports_Sum3`, `Heuristics_ExtMismatch_3`, `Autostart_TempUnsigned_3`, `Autostart_ProgramFilesSigned_Null`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: container inspection, heuristics, file analyzer`.

### Task 4: EngineLocator + ClamAvEngine (clamd INSTREAM)

**Files:** Create `Engines/EngineLocator.cs`, `Engines/ClamAvEngine.cs`, tests `EngineLocatorTests.cs`, `ClamAvEngineTests.cs` (Integration).

**Interfaces:**
- Consumes: `IFileEngine` (Models.cs).
- Produces:
  - `static class EngineLocator { string? ClamAvDir(); string? YaraExe(); string? YaracExe(); string? Nmap(); string? InEngines(AppPaths p, string searchPattern); }` — PATH, process env yerine kayıt defterinden (Machine + User) okunur (exe PATH güncellemesinden önce açılmış olabilir); ClamAV için yedek `%LOCALAPPDATA%\Programs\clamav-*\clamd.exe` (en yeni klasör); YARA için yedek `%LOCALAPPDATA%\Microsoft\WinGet\Packages\VirusTotal.YARA_*\yara64.exe`; nmap için yedek `%ProgramFiles(x86)%\Nmap\nmap.exe`; `InEngines` birden çok eşleşmede `FileVersionInfo` en yüksek olanı döner.
  - `sealed class ClamAvEngine : IFileEngine, IAsyncDisposable` — `static Task<ClamAvEngine> StartAsync(AppPaths p, string clamDir, CancellationToken ct)`; `Name = "ClamAV"`; `Task<Detection?> ScanStreamAsync(Stream s, string displayName, CancellationToken ct)`; `DisposeAsync` clamd'yi `SHUTDOWN` komutuyla kapatır, 10 sn içinde kapanmazsa `Kill(entireProcessTree:true)`.
- StartAsync: `TcpListener(IPAddress.Loopback, 0)` ile boş port bul ve bırak; `data\clamd.conf` yaz: `TCPSocket {port}`, `TCPAddr 127.0.0.1`, `DatabaseDirectory {clamDir}\database`, `MaxThreads {Environment.ProcessorCount}`, `StreamMaxLength 200M`, `MaxFileSize 200M`, `MaxScanSize 400M`, `LogFile {data\logs\clamd.log}`; `clamd.exe -c <conf>` başlat (pencere yok); 120 sn içinde `zPING\0` → `PONG` bekle, yoksa öldür ve `TimeoutException`.
- Tarama: dosya başına yeni bağlantı, `zINSTREAM\0`, 64 KB parçalar `[4 bayt big-endian uzunluk][veri]`, bitiş `00 00 00 00`; yanıt `stream: OK` → null, `stream: {ad} FOUND` → `Detection("ClamAV", path, ad, true)`, `ERROR` → `IOException`. Yol hiç clamd'ye gitmez (Türkçe yol sorunu yok). `ScanFilesAsync` en fazla `ProcessorCount` paralel; açılamayan dosya için `UnauthorizedAccessException`/`IOException` çağırana fırlar (Task 9 yakalar).

- [ ] **Step 1: Failing tests**
  - `Locator_FindsInstalledTools` (Integration): `ClamAvDir()`, `YaraExe()`, `Nmap()` null değil.
  - `InEngines_PicksHighestVersion` (iki sahte dosya yerine: `cmd.exe` ve `notepad.exe` kopyaları farklı adlarla, desen ikisini eşler → sürümü yüksek olan).
  - `Eicar_Found` (Integration): `ThreatName` içerir "Eicar".
  - `Eicar_InTurkishPath_Found` (Review Focus 1): `Şüpheli Klasör ğüı\ö ç.com`.
  - `CleanFile_NoDetection`.
  - `Dispose_StopsClamd`: dispose sonrası clamd süreci yok.
- [ ] **Step 2:** `dotnet test --filter "FullyQualifiedName~EngineLocatorTests|FullyQualifiedName~ClamAvEngineTests"` → FAIL.
- [ ] **Step 3:** Uygula. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: engine locator, clamd INSTREAM engine`.

### Task 5: YaraEngine (+ FileAnalyzer entegrasyon testi)

**Files:** Create `Engines/YaraEngine.cs`, test `YaraEngineTests.cs`, `FileAnalyzerTests.cs`.

**Interfaces:**
- Consumes: `IFileEngine`, `EngineLocator`.
- Produces: `sealed class YaraEngine(string yaraExe, string compiledRules) : IFileEngine` (`Name="YARA"`); `static Task<string> YaraEngine.CompileAsync(string yaracExe, IReadOnlyList<string> ruleFiles, string outPath, CancellationToken ct)`; `static IReadOnlyList<Detection> YaraEngine.ParseOutput(string stdout, IReadOnlyDictionary<string,string>? pathMap)`.
- Çalıştırma: `yara64.exe -C -w -f -p {ProcessorCount} --scan-list <liste> <compiledRules>`; liste dosyası UTF-8, 500 yollu partiler. Çıktı satırı `Kural yol` → ilk boşlukta böl. `Detection("YARA", path, kural, false)`.
- Türkçe yol: Step 1'deki `Yara_TurkishPath` testi önce düz yol ile denenir; **başarısız olursa** ASCII olmayan yollar `%TEMP%\vs-yara\{guid}{ext}` altına kopyalanıp taranır, `pathMap` ile gerçek yola geri çevrilir, kopyalar silinir. Başarılıysa kopyalama kodu yazılmaz.

- [ ] **Step 1: Failing tests**
  - `ParseOutput_SplitsRuleAndPathWithSpaces` (`"Mal_Rule C:\\a b\\c.exe"` → kural `Mal_Rule`, yol `C:\a b\c.exe`).
  - `Compile_And_Scan_Eicar` (Integration): test kuralı `rule eicar { strings: $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" condition: $a }` derlenir, EICAR eşleşir, `IsDefinitive==false`.
  - `Yara_TurkishPath` (Review Focus 1).
  - `ManyFiles_Batches` (1 200 temiz dosya + 1 EICAR → tek tespit).
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula. **Step 4:** Run → PASS.
- [ ] **Step 5: FileAnalyzer testleri** (Integration, VT null): `Analyze_Eicar_Malicious` (ClamAV gerekçesi), `Analyze_ZipWithEicar_InnerMalicious` (üst karar Malicious, gerekçe içerir "Arşiv içinde"), `Analyze_Cmd_Clean` (imza Valid, Clean). Run → PASS.
- [ ] **Step 6:** Commit `feat: yara engine, file analyzer integration`.

### Task 6: VirusTotal istemcisi + API anahtarı deposu

**Files:** Create `VirusTotal/VtClient.cs`, `VirusTotal/ApiKeyStore.cs`, tests `VtClientTests.cs`, `ApiKeyStoreTests.cs`, `Fixtures/vt-file-found.json`, `Fixtures/vt-analysis-completed.json`. NuGet: `System.Security.Cryptography.ProtectedData`.

**Interfaces:**
- Produces:
  - `sealed class ApiKeyStore(AppPaths p)` → `string? Load()`, `void Save(string key)`, `void Delete()`; dosya `data\vt.key`, `ProtectedData.Protect(..., DataProtectionScope.CurrentUser)`.
  - `sealed class VtClient(HttpClient http, string apiKey, TimeProvider? time = null) : IVtLookup` →
    - `Task<VtResult> LookupAsync(string sha256, CancellationToken ct)` — `GET https://www.virustotal.com/api/v3/files/{sha256}`, başlık `x-apikey`; 200 → `data.attributes.last_analysis_stats` (`malicious`, `suspicious`; `Total` = tüm sayıların toplamı) + `last_analysis_results` (motor → `category`, `result`); 404 → NotFound; 401/403 → Unavailable `"API anahtarı geçersiz"`; 429 → 60 sn bekle, bir kez tekrar, yine 429 → Unavailable `"VirusTotal kotası doldu"`; ağ hatası → Unavailable `"VirusTotal'a ulaşılamadı"`. `Permalink = https://www.virustotal.com/gui/file/{sha256}`.
    - `Task<VtResult> UploadAndWaitAsync(string path, IProgress<string>? progress, CancellationToken ct)` — ≤ 32 MB `POST /api/v3/files` (multipart `file`); büyükse önce `GET /api/v3/files/upload_url`; 650 MB üstü → Unavailable `"VirusTotal 650 MB'tan büyük dosya kabul etmiyor"`. Dönen `data.id` ile `GET /api/v3/analyses/{id}` 20 sn arayla, `attributes.status=="completed"` olana kadar, en fazla 10 dk; sonra `LookupAsync(sha256)`.
    - `Task<IReadOnlyDictionary<string,VtResult>> LookupManyAsync(IReadOnlyList<string> sha256s, int max, CancellationToken ct)`.
    - Hız sınırı: kayan pencerede 60 sn'de en fazla 4 istek (`TimeProvider` ile test edilir).
  - `VtClient.FromStore(ApiKeyStore s)` → anahtar yoksa null (çağıranlar `VtStatus.Disabled` gösterir).

- [ ] **Step 1: Failing tests** (sahte `HttpMessageHandler`, `FakeTimeProvider`)
  - `Lookup_Found_ParsesStatsAndEngines` (fixture → Malicious 12, Total, motor listesi).
  - `Lookup_404_NotFound`, `Lookup_401_Unavailable_KeyMessage`, `Lookup_429Twice_Unavailable_Quota`, `Lookup_NetworkError_Unavailable` (Review Focus 3).
  - `RateLimit_FifthRequestWaits60s`.
  - `Upload_Small_PostsMultipart_ThenPolls` (ilk analiz yanıtı `queued`, ikincisi `completed`).
  - `Upload_Over650MB_Unavailable` (gerçek dosya değil: `FileInfo` uzunluğu sahte akışla / seyrek dosya `fsutil` olmadan `FileStream.SetLength`).
  - `ApiKeyStore_RoundTrip_FileIsNotPlaintext`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: virustotal v3 client, dpapi key store`.

### Task 7: Raporlar — JSON, HTML, fark

**Files:** Create `Reports/ReportStore.cs`, `Reports/HtmlReport.cs`, `Reports/ReportDiff.cs`, tests `ReportStoreTests.cs`, `HtmlReportTests.cs`, `ReportDiffTests.cs`.

**Interfaces:**
- Produces:
  - `sealed class ReportStore(AppPaths p)` → `string Save(ScanReport r)` (`reports\{yyyyMMdd-HHmmss}-{kind}.json` + aynı adla `.html`, JSON yolunu döner), `IReadOnlyList<(string JsonPath, ScanKind Kind, DateTimeOffset StartedAt, int ThreatCount)> List()` (yeni → eski), `ScanReport Load(string jsonPath)`.
  - `static string HtmlReport.Render(ScanReport r)` — tek dosya, satır içi CSS, `prefers-color-scheme` ile açık/koyu; bölümler: özet (tür, süre, istatistik), tehditler (yol, karar, gerekçeler), motor çalışmaları, kalıcılık, ağ, taranamayanlar, dosya raporu (varsa: hash'ler, imza, PE bölümleri, şüpheli API'ler, strings, arşiv, VT tablosu). Tüm metin `WebUtility.HtmlEncode`.
  - `sealed record ReportDiffResult(IReadOnlyList<TargetResult> NewThreats, IReadOnlyList<TargetResult> ResolvedThreats, IReadOnlyList<PersistenceEntry> NewPersistence, IReadOnlyList<PersistenceEntry> RemovedPersistence)`; `static ReportDiffResult ReportDiff.Compare(ScanReport older, ScanReport newer)` — tehdit anahtarı `Path|ilk ThreatName` (büyük/küçük harf duyarsız), kalıcılık anahtarı `PersistenceEntry.Key`.

- [ ] **Step 1: Failing tests**
  - `Save_WritesJsonAndHtml_ListNewestFirst`.
  - `Html_EncodesPaths` (yol `C:\<script>.exe` → çıktıda `&lt;script&gt;`), `Html_ContainsVerdictReasons`.
  - `Diff_NewPersistence_Detected`, `Diff_ResolvedThreat_Detected`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: json/html reports and diff`.

### Task 8: WPF kabuğu + Dosya Analizi + Ayarlar(VT anahtarı) + ilk yayın

**Files:** Create `src/VirusScanner.App/VirusScanner.App.csproj` (`net10.0-windows`, `UseWPF`, `ApplicationManifest=app.manifest`, `<NoWarn>WPF0001</NoWarn>`), `app.manifest`, `App.xaml(.cs)`, `MainWindow.xaml(.cs)`, `Pages/FileAnalysisPage.xaml`, `Pages/SettingsPage.xaml`, `ViewModels/MainViewModel.cs`, `FileAnalysisViewModel.cs`, `SettingsViewModel.cs`. NuGet: `CommunityToolkit.Mvvm`.

**Interfaces:**
- Consumes: `AppPaths.Default`, `FileAnalyzer`, `ClamAvEngine.StartAsync`, `YaraEngine`, `VtClient.FromStore`, `ApiKeyStore`, `ReportStore`.
- Produces: `MainWindow` sol menü (`ListBox` → `Frame`): Pano, Sistem Taraması, Dosya Analizi, Ağ, Karantina, Geçmiş, Ayarlar (henüz yapılmayanlar "Yakında" sayfası). Komut satırı: `--analyze "<yol>"` → Dosya Analizi sayfası o dosyayla açılır; `--scan "<klasör>"` → Sistem Taraması Özel profil (Task 13'te bağlanır).
- `App.xaml`: `ThemeMode="System"`. Başlangıçta `AppPaths.Default.EnsureCreated()`; VT anahtarı yoksa bir kez Türkçe diyalog: "VirusTotal API anahtarını gir (boş bırakırsan VirusTotal özellikleri kapalı kalır)" + virustotal.com hesap sayfası bağlantısı.
- Dosya Analizi: sürükle-bırak alanı + "Dosya seç"; ilerleme metni; üstte karar bandı (Temiz yeşil / Şüpheli turuncu / Zararlı kırmızı) ve gerekçeler; `Expander` bölümleri (Genel, İmza, PE, Strings, Arşiv/Office/PDF, Motorlar, VirusTotal tablosu `DataGrid`); VT NotFound ise "VirusTotal'a yükle" düğmesi → onay diyaloğu metni: "Dosya VirusTotal'a yüklenecek. Yüklenen dosyalar ücretli VirusTotal kullanıcıları tarafından indirilebilir. Kişisel belge yükleme. Devam edilsin mi?"; "Raporu aç" (HTML'i varsayılan tarayıcıda açar). ClamAV başlatma 10–30 sn sürer → "ClamAV imzaları yükleniyor…" gösterilir.
- Ayarlar (bu task'ta sadece): VT anahtarı (maskeli kutu, Kaydet, Sil).

- [ ] **Step 1:** Projeyi oluştur, çözüme ekle, `dotnet build src/VirusScanner.sln` → 0 hata.
- [ ] **Step 2:** Sayfaları ve VM'leri yaz; `dotnet build` → 0 hata.
- [ ] **Step 3:** Yayın (Global Constraints'teki komut), `publish\VirusScanner.exe`'yi köke kopyala.
- [ ] **Step 4: Elle doğrulama** (kullanıcıyla): exe açılınca UAC çıkar; EICAR dosyası sürüklenince **Zararlı** + "ClamAV: Eicar-Test-Signature"; `C:\Windows\System32\cmd.exe` → **Temiz**, imza Valid; VT anahtarı girildiyse cmd.exe için VT tablosu dolu; HTML rapor açılır; koyu temada okunur.
- [ ] **Step 5:** Commit `feat: wpf shell, file analysis page, first publish`.

---

## Milestone 2 — Sistem Taraması, Kalıcılık, Dış Motorlar, Karantina

### Task 9: Tarama hedefleri, hariç tutmalar, SystemScanner (dosya kısmı)

**Files:** Create `Scanning/ScanTargets.cs`, `Scanning/Exclusions.cs`, `Scanning/SystemScanner.cs`, `PauseGate.cs`, tests `ScanTargetsTests.cs`, `ExclusionsTests.cs`, `SystemScannerTests.cs`.

**Interfaces:**
- Consumes: `IFileEngine`, `FileFacts.Hash`, `Heuristics`, `VerdictEngine`, `VtClient`, `PersistenceCollector`/`ProcessCollector` (Task 10, arayüzleri burada `Func` olarak enjekte edilir), `ISystemScanner` (Task 11).
- Produces:
  - `static readonly IReadOnlySet<string> ScanTargets.ExecExtensions` = `.exe .dll .scr .sys .ps1 .vbs .vbe .js .jse .wsf .bat .cmd .lnk .hta .msi .jar .com .cpl`
  - `static IEnumerable<string> ScanTargets.Enumerate(ScanKind kind, string? customRoot, IEnumerable<string> extraFiles)` — Quick: `extraFiles` (süreç/modül/kalıcılık yolları) + `%TEMP%`, `C:\Windows\Temp`, `%USERPROFILE%\Downloads` (tüm dosyalar) + `%APPDATA%`, `%LOCALAPPDATA%`, `C:\ProgramData` (sadece `ExecExtensions`) + tarayıcı eklenti klasörleri (Task 10 yolları); Full: `DriveInfo.GetDrives()` `DriveType.Fixed && IsReady` kökleri, tüm dosyalar; Custom: `customRoot` altı tüm dosyalar. `EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }`; uygulama kökünün `quarantine\` klasörü her zaman atlanır; yollar tekilleştirilir (büyük/küçük harf duyarsız).
  - `sealed class Exclusions(AppPaths p)` → `data\exclusions.json` `{ Paths: [], Hashes: [] }`; `bool IsExcludedPath(string path)` (önek, büyük/küçük harf duyarsız, klasör sınırına saygılı: `C:\a` → `C:\ab` hariç değil), `bool IsExcludedHash(string sha256)`, `void AddPath`, `void AddHash`, `void Remove…`, `MarkFalsePositive(TargetResult r)` = `AddHash(r.Sha256)`.
  - `sealed class PauseGate` → `void Pause()`, `void Resume()`, `bool IsPaused`, `Task WaitAsync(CancellationToken ct)`.
  - `sealed record ScanProgress(long Done, long Queued, string? Current, int Threats, string Phase)`.
  - `sealed record ScanRequest(ScanKind Kind, string? CustomRoot, IReadOnlySet<string> Engines /* "ClamAV","YARA","MSRT","AdwCleaner","HitmanPro","KVRT" */)`.
  - `sealed class SystemScanner(AppPaths p, Exclusions ex, Func<CancellationToken,Task<IReadOnlyList<IFileEngine>>> startFileEngines, IReadOnlyList<ISystemScanner> systemScanners, VtClient? vt, Func<IReadOnlyList<PersistenceEntry>> collectPersistence, Func<IReadOnlyList<string>> collectProcessImages)` → `Task<ScanReport> RunAsync(ScanRequest req, IProgress<ScanProgress> progress, PauseGate pause, CancellationToken ct)`.
- Akış: kalıcılık + süreçler topla → hedefleri `Channel<string>` (sınırlı 10 000) ile `ProcessorCount` işçiye dağıt → her dosya: hariç yol ise atla; aç/hash'le (hata → `Unreadable` "yol: mesaj", Review Focus 2); hariç hash ise atla; > 200 MB ise sadece hash (VT adayı olarak işaretlenir, motor taraması yok); değilse ClamAV akışı; YARA yolları ayrıca toplu (`YaraEngine.ScanFilesAsync` 500'lük partiler) → kalıcılık/süreç görüntüleri için `SignatureChecker` + `PeAnalyzer` + `Heuristics.ForFile` + `ForAutostart` → seçili `ISystemScanner`'lar sırayla → Şüpheli ve > 200 MB adaylar için `vt.LookupManyAsync(max: 20)` → `VerdictEngine` → `ScanReport` (Clean olmayanlar `Results`, sayılar `Stats`). İptal: o ana kadarki sonuçlarla rapor döner, `Errors`'a değil `Phase="İptal edildi"`. Duraklatma: işçiler her dosyadan önce `pause.WaitAsync`.

- [ ] **Step 1: Failing tests**
  - `Exclusions_PathBoundary` (`C:\a` hariç, `C:\ab\x` değil), `Exclusions_FalsePositive_AddsHash`.
  - `Enumerate_Custom_SkipsQuarantineAndReparse` (junction oluştur `mklink /J` → içeriği gezilmez).
  - `Scanner_Custom_FindsEicar_Malicious` (Integration; dış tarayıcısız).
  - `Scanner_LockedFile_GoesToUnreadable` (`FileShare.None` ile açık tutulan dosya → `Unreadable` 1, tarama tamamlanır) — Review Focus 2.
  - `Scanner_Over200MB_HashOnly` (`FileStream.SetLength(201 MB)` seyrek dosya → motor çağrılmaz, sahte motor sayaçla doğrulanır).
  - `Scanner_Cancel_ReturnsPartialReport`, `Scanner_Pause_StopsProgress`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: scan targets, exclusions, system scanner pipeline`.

### Task 10: Kalıcılık ve süreç toplayıcıları

**Files:** Create `Persistence/CommandLineParser.cs`, `Persistence/PersistenceCollector.cs`, `Persistence/ProcessCollector.cs`, tests `CommandLineParserTests.cs`, `PersistenceCollectorTests.cs`. NuGet: `System.Management`.

**Interfaces:**
- Produces:
  - `static string? CommandLineParser.ResolveImage(string command)` — env değişkenlerini aç; tırnaklı ilk token; tırnaksızsa boşluklara bölüp `.exe` ile biten en kısa var olan önek; `rundll32.exe x.dll,Entry` → `x.dll`; `regsvr32 /s x.dll` → `x.dll`; yalın ad (`svchost.exe`) → `System32` altında; `\??\` ve `\SystemRoot\` önekleri çözülür.
  - `sealed class PersistenceCollector(RegistryKey? hklmOverride = null, RegistryKey? hkcuOverride = null, string? tasksDirOverride = null)` → `IReadOnlyList<PersistenceEntry> Collect()` kaynakları:
    - Run/RunOnce: `HKLM` ve `HKCU` `Software\Microsoft\Windows\CurrentVersion\Run(Once)` + `HKLM\Software\WOW6432Node\…\Run(Once)`.
    - Winlogon: `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon` `Shell` (≠ `explorer.exe`) ve `Userinit` (≠ `C:\Windows\system32\userinit.exe,`) → sadece varsayılandan farklıysa.
    - IFEO: `…\Image File Execution Options\*\Debugger` değeri olanlar.
    - Servisler: `HKLM\SYSTEM\CurrentControlSet\Services\*` `ImagePath` olan, `Start` ≤ 2 olanlar.
    - Zamanlanmış görevler: `C:\Windows\System32\Tasks` altındaki XML dosyaları, `Actions/Exec/Command` + `Arguments`, `Settings/Enabled` false olanlar hariç.
    - Başlangıç klasörleri: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp` (.lnk hedefi `WScript.Shell` COM ile).
    - WMI: `root\subscription` `__FilterToConsumerBinding` → `CommandLineEventConsumer.CommandLineTemplate` / `ActiveScriptEventConsumer` (yönetici gerekir; değilse atlanır).
    - Tarayıcı eklentileri: Chrome/Edge/Brave `User Data\*\Extensions\{id}\{ver}\manifest.json` (`name`, eklenti klasörü `ImagePath`), Firefox `Profiles\*\extensions.json` (`addons[].defaultLocale.name`, `path`).
    - Her girdi için `ImagePath = ResolveImage(Command)` ve var olan dosyalar için `SignatureChecker.Check`.
  - `static IReadOnlyList<string> ProcessCollector.ImagesAndModules()` — `Process.GetProcesses()` her biri için `MainModule.FileName` + `Modules` (erişim hatası yutulur), tekil.
  - `static IReadOnlyList<string> PersistenceCollector.BrowserExtensionDirs()` (Task 9 Quick hedefleri için).

- [ ] **Step 1: Failing tests**
  - `ResolveImage_Cases` tablo testi: `"\"C:\\Program Files\\A\\a.exe\" -x"` → `C:\Program Files\A\a.exe`; `"%windir%\\system32\\rundll32.exe C:\\x\\y.dll,Run"` → `C:\x\y.dll`; `"svchost.exe -k netsvcs"` → `C:\Windows\System32\svchost.exe`; `"\\SystemRoot\\System32\\drivers\\a.sys"` → `C:\Windows\System32\drivers\a.sys`.
  - `Collect_RunKey_FromOverride` (`HKCU\Software\VirusScannerTest\…\Run` altında sahte anahtar, override ile → girdi var, `Kind==RunKey`; test sonunda anahtar silinir).
  - `Collect_ScheduledTask_FromXml` (Fixture `Fixtures/task.xml`, `tasksDirOverride`).
  - `Collect_Live_ReturnsServices` (canlı sistem, en az bir `Service` girdisi).
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: persistence and process collectors`.

### Task 11: ProcessRunner + dış tarayıcılar (MSRT, AdwCleaner, HitmanPro, KVRT) + başlatıcılar

**Files:** Create `ProcessRunner.cs`, `Engines/ExternalScanners.cs`, `Engines/ExternalParsers.cs`, tests `ProcessRunnerTests.cs`, `ExternalParsersTests.cs`, `Fixtures/msrt-*.log`, `adwcleaner-*.txt`, `hitmanpro-*.txt`, `kvrt-*.*`.

**Interfaces:**
- Produces:
  - `sealed record ProcessResult(int ExitCode, string StdOut, string StdErr, bool TimedOut)`; `static Task<ProcessResult> ProcessRunner.RunAsync(string exe, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct, string? workDir = null)` — `ArgumentList`, pencere yok; zaman aşımı/iptalde `Kill(entireProcessTree: true)`.
  - Aşağıdaki dört sınıf `ISystemScanner`'ı (Models.cs) uygular.
  - `MsrtScanner`: `InEngines("Windows-KB890830-x64*.exe")`; argüman Quick `/Q /N`, Full/Custom `/Q /F /N` (`/N` = sadece tespit, MSRT kendisi silmez); log `%windir%\debug\mrt.log`'a ekleneni okur (başlangıçtaki dosya boyutundan itibaren, BOM'a göre kodlama); zaman aşımı 3 saat.
  - `AdwCleanerScanner`: `adwcleaner.exe /eula /scan /noreboot`; log `C:\AdwCleaner\Logs\` altındaki en yeni `AdwCleaner[S*].txt`; zaman aşımı 1 saat.
  - `HitmanProScanner`: `HitmanPro_x64.exe /scan /noinstall /quiet /log="{data\logs\hitmanpro-{ts}.txt}"`; zaman aşımı 2 saat.
  - `KvrtScanner`: `KVRT.exe -accepteula -silent -dontencrypt -details -processlevel 1 -d "{data\kvrt}"` (Full'da `-allvolumes` ek); rapor `data\kvrt` altındaki en yeni rapor; zaman aşımı 4 saat; `KVRT.exe` yoksa `IsAvailable=false` → `EngineStatus.Skipped` "KVRT indirilmemiş, Güncelle'ye bas".
  - `ExternalParsers.Msrt(string)`, `.AdwCleaner(string)`, `.HitmanPro(string)`, `.Kvrt(string)` → `IReadOnlyList<Detection>` (hepsi `IsDefinitive=true`).
  - `static class LaunchOnly { void Eset(AppPaths p); void Housecall(AppPaths p); }` — `Process.Start` (`UseShellExecute=true`), bekleme yok.
  - `static void EngineSetup.CopyUserScanners(AppPaths p, string sourceDir)` — 5 exe'yi `engines\`'e kopyalar, var olanın üzerine sadece kaynak daha yeniyse yazar; kaynak dosyalara dokunmaz.

- [ ] **Step 1: Failing tests**
  - `Runner_Timeout_KillsTree` (`cmd /c ping -n 30 127.0.0.1`, zaman aşımı 1 sn → `TimedOut`, süreç yok) — Review Focus 4.
  - `Runner_CapturesStdout` (`cmd /c echo merhaba`).
  - `Scanner_Unavailable_IsSkipped` (boş `engines\` → `EngineStatus.Skipped`).
- [ ] **Step 2: Fixture topla (elle, bir kez, yönetici PowerShell):** her aracı yukarıdaki argümanlarla temiz sistemde çalıştır, oluşan log/raporu `Fixtures/<araç>-clean.*` olarak kaydet. Satır biçimini incele; tespit satırının biçimi aracın belgesinden/logundaki şablondan çıkarılıp `Fixtures/<araç>-detected.*` elle yazılır (ör. MSRT `->Threat detected:` / `Results Summary` bölümü, AdwCleaner `***** [ … ] *****` bölüm başlıkları altındaki `Detected` satırları, KVRT XML/rapor `Detected`/`Threat` öğeleri). **Gerçek biçim varsayımlardan farklıysa parser fixture'a uyar ve bu plan satırı fixture adıyla güncellenir.**
- [ ] **Step 3: Failing parser tests** — her araç için `<Araç>_Clean_NoDetections`, `<Araç>_Detected_ParsesNameAndPath`.
- [ ] **Step 4:** Run → FAIL. **Step 5:** Uygula. **Step 6:** Run → PASS.
- [ ] **Step 7:** `EngineSetup.CopyUserScanners(AppPaths.Default kökü, @"C:\Users\Bora\Desktop\Programs\- Utilities\Usefull Programs\Scanners")` çalıştır; `engines\`'te 5 dosya.
- [ ] **Step 8:** Commit `feat: external scanners, process runner, launchers`.

### Task 12: Karantina, süreç sonlandırma, kalıcılık kaldırma

**Files:** Create `Remediation/Quarantine.cs`, `Remediation/ProcessKiller.cs`, `Remediation/PersistenceRemover.cs`, tests `QuarantineTests.cs`, `ProcessKillerTests.cs`, `PersistenceRemoverTests.cs`.

**Interfaces:**
- Produces:
  - `sealed record QuarantineItem(Guid Id, string OriginalPath, string Sha256, string ThreatName, DateTimeOffset QuarantinedAt, string? Sddl, bool PendingDeleteOnReboot)`.
  - `sealed class Quarantine(AppPaths p)` → `QuarantineItem Add(string path, string threatName)`; `IReadOnlyList<QuarantineItem> List()`; `string Restore(Guid id)` (yazılan yolu döner); `void Delete(Guid id)`.
  - Biçim: `quarantine\{id}.qbin` = `[12 bayt nonce][16 bayt tag][AES-256-GCM şifreli veri]`, anahtar `SHA256("VirusScanner-quarantine-v1")` (gizli değil; amaç çalıştırılamaması ve diğer AV'lerin yeniden yakalamaması — kodda yorum), metadata `{id}.json`. `Add`: oku → şifrele → yaz → geri çöz ve SHA256 doğrula → ancak sonra orijinali sil; silme kilit yüzünden olmazsa `MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)` ve `PendingDeleteOnReboot=true`. SDDL `FileSecurity.GetSecurityDescriptorSddlForm(AccessControlSections.Access)`. `Restore`: hedef varsa `{ad} (geri yüklendi){uzantı}` (o da varsa ` (2)`, …) — Review Focus 5; SDDL geri uygulanır; karantina dosyaları silinir. 
  - `enum KillOutcome { Killed, RefusedCritical, NotFound, Failed }`; `static KillOutcome ProcessKiller.Kill(int pid)`; `static IReadOnlyList<int> ProcessKiller.PidsForImage(string imagePath)`; kritik liste Global Constraints'te.
  - `sealed record RemovalRecord(Guid Id, PersistenceEntry Entry, string Action, string? Backup, DateTimeOffset At)`; `sealed class PersistenceRemover(AppPaths p)` → `RemovalRecord Remove(PersistenceEntry e)`, `void Undo(Guid id)`, kayıtlar `data\removals.json`. Eylemler (en az yıkıcı): RunKey/Winlogon/Ifeo → değeri sil, eski veri `Backup`'ta; Service → `Start`'ı 4 (Disabled) yap + `sc stop`, eski `Start` yedekte; ScheduledTask → `schtasks /Change /TN <ad> /Disable`; StartupFolder → dosyayı `Quarantine.Add`; Wmi → binding'i sil (`Backup` = binding/filter/consumer özellikleri JSON, Undo yok, UI uyarır); BrowserExtension → eklenti klasörünü karantinaya değil, kullanıcıya tarayıcıdan kaldırmasını söyleyen `Action="Elle kaldırılmalı"`.

- [ ] **Step 1: Failing tests**
  - `Add_Encrypts_DeletesOriginal_HashVerified` (`.qbin` içinde EICAR baytları yok).
  - `Restore_RestoresBytesAndAcl`.
  - `Restore_WhenTargetExists_UsesSuffix` — Review Focus 5.
  - `Add_LockedFile_PendingReboot` (Admin trait; değilse skip).
  - `Kill_Critical_Refused` (`lsass`, kendi PID'i), `Kill_ChildProcess_Killed` (`ping -n 30` başlat, öldür).
  - `Remove_RunKey_ThenUndo` (test anahtarı override ile).
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: quarantine, process killer, persistence remover`.

### Task 13: Arayüz — Pano, Sistem Taraması, Karantina, Geçmiş, Ayarlar(hariç tutmalar)

**Files:** Create `Pages/DashboardPage.xaml`, `Pages/SystemScanPage.xaml`, `Pages/QuarantinePage.xaml`, `Pages/HistoryPage.xaml`, ilgili ViewModel'ler; modify `SettingsPage.xaml`, `MainWindow` (komut satırı `--scan`); create `System/RealtimeProtectionCheck.cs` + test.

**Interfaces:**
- Consumes: Task 9–12'nin hepsi, `ReportStore`, `ReportDiff`, `LaunchOnly`.
- Produces: `static (bool Active, string Detail) RealtimeProtectionCheck.Get()` — `root\SecurityCenter2` `AntiVirusProduct.productState` bit `0x1000` açık **ve** ürün Defender ise `WinDefend` servisi var ve çalışıyor; değilse Active=false, Detail ör. "Defender kayıtlı ama servisi yok".
- Pano: kırmızı bant "Gerçek zamanlı koruma yok — bu program sadece istediğinde tarar" (Active=false iken); motor tablosu (ad, bulundu mu, sürüm, imza/veri tarihi); son tarama özeti; "Güncelle" düğmesi ve son güncelleme zamanları (Task 15'te bağlanır); ESET ve Housecall "Aç" düğmeleri.
- Sistem Taraması: profil seçimi (Hızlı/Tam/Özel + klasör seç), motor onay kutuları (sadece `IsAvailable` olanlar etkin; varsayılan hepsi açık), Başlat/Duraklat/İptal, ilerleme (aşama, sayı, geçerli dosya, tehdit sayısı); bitince sonuç tablosu (seçim kutusu, yol, karar, gerekçeler) ve eylemler: "Karantinaya al", "Süreci sonlandır ve karantinaya al", "Kalıcılık öğesini kaldır", "Yanlış pozitif", "VirusTotal'da sor" — her biri seçilen öğeleri listeleyen onay diyaloğu; kalıcılık sekmesi (tüm girdiler, imza durumu, şüpheli olanlar üstte).
- Karantina: liste; "Geri yükle", "Kalıcı sil" (onay: "Bu dosya kalıcı olarak silinecek ve geri alınamaz.").
- Geçmiş: rapor listesi; "Aç" (HTML); iki rapor seçip "Karşılaştır" → yeni/çözülen tehditler, yeni/kalkan kalıcılık.
- Ayarlar: hariç tutma listesi (yol ekle/çıkar, hash çıkar).

- [ ] **Step 1: Failing test** `RealtimeCheck_ReturnsDetail` (Detail boş değil) → FAIL → uygula → PASS.
- [ ] **Step 2:** Sayfaları yaz; `dotnet build` → 0 hata.
- [ ] **Step 3:** Yayınla, köke kopyala.
- [ ] **Step 4: Elle doğrulama:** Pano'da kırmızı bant görünür; `Downloads`'a EICAR koy → Hızlı tarama bulur → Karantinaya al → dosya yok, Karantina sayfasında var → Geri yükle → dosya geri; Duraklat/İptal çalışır; Geçmiş'te iki rapor karşılaştırılır; MSRT motoru açıkken Hızlı tarama raporunda `MSRT: Ok`.
- [ ] **Step 5:** Commit `feat: dashboard, system scan, quarantine, history pages`.

---

## Milestone 3 — Ağ

### Task 14: Ağ taraması

**Files:** Create `Network/ConnectionTable.cs`, `ThreatIntel.cs`, `HijackChecks.cs`, `WifiSecurity.cs`, `LanScanner.cs`, `NetworkScanner.cs`, `Pages/NetworkPage.xaml` + VM; tests `ThreatIntelTests.cs`, `HijackChecksTests.cs`, `LanScannerTests.cs`, `ConnectionTableTests.cs`, `Fixtures/feodo.txt`, `threatfox.csv`, `nmap-sn.xml`, `nmap-ports.xml`.

**Interfaces:**
- Produces:
  - `sealed record TcpConnection(IPEndPoint Local, IPEndPoint Remote, string State, int Pid, string? ProcessPath)`; `static IReadOnlyList<TcpConnection> ConnectionTable.Get()` — `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`, AF_INET ve AF_INET6).
  - `sealed class ThreatIntel` → `static ThreatIntel Load(AppPaths p)` (`data\intel\feodo.txt`, `data\intel\threatfox.csv`), `string? Match(IPAddress ip)` (kaynak adı: "Feodo Tracker" / "ThreatFox: {malware}"). Feodo: `#` olmayan satırlar IP. ThreatFox CSV: `#` olmayan satırlar, tırnaklı alanlar, `ioc_value` sütunu `ip:port` → IP.
  - `static IReadOnlyList<NetworkFinding> HijackChecks.Hosts(string hostsPath)` — yorum olmayan satırlar Info; alan adı `microsoft.com, windowsupdate.com, windows.com, virustotal.com, kaspersky, eset, malwarebytes, trendmicro, sophos, clamav.net, google.com` içerenler Danger "Güvenlik/güncelleme sitesi yönlendirilmiş".
  - `HijackChecks.Dns()` — etkin adaptörlerin DNS sunucuları; özel ağ aralığı (10/8, 172.16/12, 192.168/16, fd00::/8, fe80::/10) veya bilinen genel çözümleyiciler (`1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 208.67.222.222, 208.67.220.220, 94.140.14.14, 94.140.15.15`) değilse Warning "Bilinmeyen DNS sunucusu".
  - `HijackChecks.Proxy()` — `HKCU\…\Internet Settings` `ProxyEnable`/`ProxyServer`/`AutoConfigURL` ve `WinHttpGetDefaultProxyConfiguration`; ayarlı olan her biri Warning (değeriyle).
  - `HijackChecks.RootCerts(AppPaths p)` — `LocalMachine\Root` + `CurrentUser\Root` parmak izleri; `data\rootcerts-baseline.json` yoksa yaz ve Info "Temel kayıt alındı"; varsa yeni parmak izleri Danger "Yeni kök sertifika: {Subject}".
  - `sealed record WifiInfo(string Ssid, string Auth, string Cipher)`; `static WifiInfo? WifiSecurity.Current()` (wlanapi `WlanQueryInterface(wlan_intf_opcode_current_connection)`); `static NetworkFinding? WifiSecurity.Assess(WifiInfo w)` — Open/WEP → Danger, WPA (v1) veya TKIP → Warning, diğer null.
  - `sealed record LanHost(string Ip, string? Mac, string? Vendor, string? Hostname, IReadOnlyList<int> OpenRiskyPorts)`; `static IReadOnlyList<(IPAddress Addr, int Prefix, bool IsPublicProfile)> LanScanner.LocalSubnets()` (IPv4, etkin, gateway'li; ağ profili `root\StandardCimv2` `MSFT_NetConnectionProfile.NetworkCategory==0` → Public); hedef = prefix ≥ 24 ise o alt ağ, < 24 ise sadece kendi adresimizin /24'ü (shortcut: /16 taraması saatler sürer); `Task<IReadOnlyList<LanHost>> LanScanner.ScanAsync(string nmap, string cidr, CancellationToken ct)` — `nmap -sn -oX - {cidr}` sonra canlı hostlara `nmap -Pn -sS -sU -p T:21,23,135,139,445,3389,5900,U:1900 --open -oX - {hostlar}`; `static IReadOnlyList<LanHost> LanScanner.ParseXml(string discoveryXml, string? portsXml)`. Riskli port adları: 21 FTP, 23 Telnet, 135 RPC, 139/445 SMB, 3389 RDP, 5900 VNC, 1900 UPnP → her biri Warning "{host}: {ad} açık".
  - `sealed class NetworkScanner(AppPaths p)` → `Task<ScanReport> RunAsync(bool includeLan, IProgress<ScanProgress> progress, CancellationToken ct)` — bağlantılar (listening ve loopback hariç uzak IP'ler `ThreatIntel.Match` → Danger "{süreç} → {ip} ({kaynak})"), Hijack, Wi-Fi, LAN; `ScanKind.Network`, bulgular `Network`'te; eşleşen bağlantının süreç görüntüsü `Results`'a Malicious değil Suspicious olarak (gerekçe "Bilinen kötü amaçlı IP'ye bağlı").
- Ağ sayfası: "Ağı tara" düğmesi; Genel profilde nmap'ten önce onay: "Genel (public) bir ağdasın. Bu ağdaki cihazları taramak başkalarının cihazlarını taramak demek ve ağ yöneticisi tarafından saldırı olarak görülebilir. Yine de taransın mı?" (Hayır → LAN atlanır); bölümler: Bağlantılar (süreç, uzak IP, durum, eşleşme; satırda "VirusTotal'da sor" → `GET /api/v3/ip_addresses/{ip}` için `VtClient.LookupIpAsync(string ip, CancellationToken ct) -> VtResult` eklenir), Ayarlar ele geçirilme, Wi-Fi, Yerel cihazlar.

- [ ] **Step 1: Failing tests**
  - `Intel_ParsesFeodoAndThreatFox_Match`.
  - `Hosts_FlagsSecurityDomainRedirect` (`0.0.0.0 www.virustotal.com` → Danger), `Hosts_DefaultFile_NoDanger`.
  - `Wifi_Assess_OpenDanger_Wpa2Null`.
  - `Lan_ParseXml_HostsAndRiskyPorts` (fixture: 2 host, biri 445 açık).
  - `Connections_Live_NonEmpty` (canlı; en az bir bağlantı, Pid > 0 olan var).
  - `RootCerts_FirstRunBaseline_ThenNoDiff`.
  - `VtIp_Lookup_ParsesStats` (sahte handler).
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula (sayfa dahil). **Step 4:** Run → PASS.
- [ ] **Step 5: Elle doğrulama:** Ağ taraması ev ağında cihaz listesini ve Wi-Fi şifreleme türünü gösterir; `hosts`'a geçici `0.0.0.0 www.virustotal.com` eklenince Danger çıkar (sonra satır kaldırılır).
- [ ] **Step 6:** Commit `feat: network scan`.

---

## Milestone 4 — Güncelleme, sağ tık menüsü, son yayın

### Task 15: UpdateService + ContextMenu + son doğrulama

**Files:** Create `System/UpdateService.cs`, `System/ContextMenu.cs`, tests `UpdateServiceTests.cs`, `ContextMenuTests.cs`; modify Pano (Güncelle + zamanlar + 4 aracın sürüm/bağlantıları), Ayarlar (sağ tık anahtarı, "Şimdi güncelle"), `App` başlangıcı.

**Interfaces:**
- Produces:
  - `sealed record UpdateState(DateTimeOffset? ClamAv, DateTimeOffset? Yara, DateTimeOffset? Intel)` → `data\state.json`.
  - `sealed class UpdateService(AppPaths p, HttpClient http, TimeProvider time)` → `Task<IReadOnlyList<string>> RunAsync(bool force, IProgress<string> progress, CancellationToken ct)` (Türkçe sonuç satırları); `static bool IsDue(DateTimeOffset? last, TimeSpan interval, DateTimeOffset now)`.
    - ClamAV (24 sa): `freshclam.exe --config-file="{clamDir}\freshclam.conf"`.
    - YARA (24 sa): `https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip` → `rules\forge\` altına aç → içindeki `.yar` + `rules\custom\*.yar` → `YaraEngine.CompileAsync` → `rules\compiled.yarc`; derleme başarısızsa eski `.yarc` korunur.
    - abuse.ch (24 sa): `https://feodotracker.abuse.ch/downloads/ipblocklist.txt`, `https://threatfox.abuse.ch/export/csv/ip-port/recent/` (zip ise aç) → `data\intel\`. Uygulama sırasında ThreatFox dışa aktarımı Auth-Key isterse ThreatFox çıkarılır, Feodo kalır ve bu satır güncellenir.
    - KVRT (7 gün, dosya tarihi): `https://devbuilds.s.kaspersky-labs.com/devbuilds/KVRT/latest/full/KVRT.exe` → `%TEMP%\vs-dl\{guid}\` → `SignatureChecker` Valid ve Signer içerir "Kaspersky" → `engines\KVRT.exe`; değilse sil ve hata satırı.
    - MSRT (35 gün): `https://go.microsoft.com/fwlink/?LinkId=212732` → aynı doğrulama, Signer içerir "Microsoft" → `engines\Windows-KB890830-x64-latest.exe`, eski `Windows-KB890830-x64-*.exe` kopyaları (engines içindekiler) silinir.
    - Diğer 4 araç: `IReadOnlyList<(string Name, string? Version, DateTimeOffset? FileDate, string DownloadUrl)> UpdateService.ManualTools()` — AdwCleaner `https://www.malwarebytes.com/adwcleaner`, ESET `https://www.eset.com/int/home/online-scanner/`, HitmanPro `https://www.hitmanpro.com/en-us/downloads`, Housecall `https://www.trendmicro.com/en_us/forHome/products/housecall.html`; dosya 90 günden eskiyse Pano'da "eski olabilir" etiketi.
  - `static class ContextMenu` → `void Enable(string exePath, RegistryKey? classesRoot = null)`, `void Disable(RegistryKey? classesRoot = null)`, `bool IsEnabled(RegistryKey? classesRoot = null)`; varsayılan kök `HKCU\Software\Classes`; anahtarlar `*\shell\VirusScanner` (`MUIVerb`="VirusScanner ile tara", `Icon`=exe, `command` = `"{exe}" --analyze "%1"`) ve `Directory\shell\VirusScanner` (`command` = `"{exe}" --scan "%1"`).
- Başlangıç: pencere açıldıktan sonra `RunAsync(force:false)` arka plan görevi olarak (UI kilitlenmez; uygulama kapanınca biter — kalıcı arka plan işi değil).

- [ ] **Step 1: Failing tests**
  - `IsDue_Cases` (null → true; 23 sa → false; 25 sa → true).
  - `Kvrt_BadSignature_NotInstalled` (sahte handler imzasız bayt döner → `engines\KVRT.exe` oluşmaz, sonuç satırı hata içerir).
  - `YaraCompileFails_KeepsOldCompiled` (bozuk `rules\custom\bad.yar`).
  - `ContextMenu_EnableDisable_TestRoot` (`HKCU\Software\VirusScannerTest\Classes` kökü; Enable → komut değeri beklenen dize; Disable → anahtar yok).
- [ ] **Step 2:** Run → FAIL. **Step 3:** Uygula + UI bağla. **Step 4:** Run → PASS.
- [ ] **Step 5:** `dotnet test src/VirusScanner.sln` (Integration dahil) → hepsi PASS.
- [ ] **Step 6:** Yayınla, köke kopyala.
- [ ] **Step 7: Uçtan uca elle doğrulama:** ilk açılışta güncelleme çalışır (KVRT indirilir, `rules\compiled.yarc` oluşur, `data\intel\feodo.txt` dolu); sağ tık menüsü açılınca Gezgin'de "VirusScanner ile tara" görünür ve EICAR'ı analiz eder; Tam tarama tüm motorlar seçiliyken tamamlanır ve rapor Geçmiş'te görünür; uygulama kapandıktan sonra `clamd.exe` ve hiçbir VirusScanner süreci çalışmıyor (`Get-Process clamd,VirusScanner -ErrorAction SilentlyContinue` boş).
- [ ] **Step 8:** Commit `feat: updates, context menu, final publish`.

---

## Sonraki sürüm notları (v1 dışında, spec gereği)
- Windows Sandbox ile dinamik analiz (S10).
- 7z/rar iç tarama, derinlik > 1 arşiv, OLE makrolarının tam ayrıştırılması (OpenMcdf).
