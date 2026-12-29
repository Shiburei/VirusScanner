# VirusScanner — Tasarım (spec)

Tarih: 2026-11-18. Kararlar grilling oturumunda S1–S24 olarak alındı; numaralar korunur.

## Genel
- Tek `VirusScanner.exe`, C# / .NET 10 WPF, self-contained single-file, Türkçe arayüz, tek kullanıcı (Bora). (S5, S8)
- Her açılışta UAC ile yönetici (`requireAdministrator`). (S6)
- Sadece isteğe bağlı (on-demand): arka plan servisi, zamanlanmış görev, gerçek zamanlı koruma yok. Pano'da "gerçek zamanlı koruma yok" uyarısı. (S7)
- Klasör düzeni: `VirusScanner\` kökünde `VirusScanner.exe`, `engines\`, `rules\`, `quarantine\`, `reports\`; kaynak `src\`. (S17)

## Motorlar (hibrit, S1, S11)
- CLI ile entegre: ClamAV (`clamd` sadece tarama süresince açık; dosya analizinden sonra en çok 3 dakika daha bekler, sonraki analiz imzaları yeniden yüklemesin), YARA + YARA-Forge kuralları, MSRT, AdwCleaner, HitmanPro, KVRT. Her taramada onay kutularıyla seçilir.
- Sadece başlatma düğmesi: ESET Online Scanner, Housecall.
- Kullanıcının 5 tarayıcısı ve KVRT `engines\` içine kopyalanır, orijinallere dokunulmaz; ClamAV/YARA/nmap kurulu yerlerinden bulunur. Dış tarayıcılar exe'ye gömülmez. (S8, S17)

## Güncelleme (S14, S23)
- Açılışta son güncelleme > 24 saat ise otomatik; ayrıca "Güncelle" düğmesi. Zamanlanmış arka plan güncellemesi yok.
- ClamAV imzaları, YARA kuralları, abuse.ch listeleri güncellenir.
- KVRT > 7 gün, MSRT > 35 gün → resmi adresten yeniden indir, kullanmadan önce Authenticode imzasını doğrula.
- Diğer 4 tarayıcının sürümü raporda/Pano'da gösterilir; eskiyse indirme sayfası bağlantısı.

## Tarama profilleri (S12, S24)
- Hızlı: süreçler + DLL'ler, kalıcılık (Run, servisler, zamanlanmış görevler, WMI, Başlangıç klasörü), Temp/AppData/İndirilenler, tarayıcı eklentileri.
- Tam: tüm sürücüler + kalıcılık. Özel: seçilen klasör/sürücü. Ağ: ayrı düğme.
- Kalıcılık modülü (Autoruns benzeri) her profilde.
- Çok çekirdekli, duraklat/iptal. 200 MB üstü dosyalar sadece hash ile kontrol.

## Ağ (S3, S13)
- Aktif bağlantılar (süreç ↔ uzak IP) yerel abuse.ch listeleriyle karşılaştırılır; bilinmeyen IP VirusTotal'a sadece kullanıcı isteyince sorulur.
- Ele geçirilme belirtileri: DNS, hosts, proxy, kök sertifikalar.
- Wi-Fi şifreleme türü (açık/WEP uyarısı).
- nmap ile bağlı alt ağda cihaz keşfi + riskli portlar (SMB, RDP, Telnet, UPnP vb.). Ağ "Genel" ise önce uyarı. Exploit/şifre kırma yok.

## Tek dosya analizi (S9, S10, S2, S15, S18)
- Hash'ler (MD5/SHA1/SHA256), gerçek dosya türü, uzantı uyuşmazlığı; Authenticode imzası (iptal dahil).
- PE: bölümler + entropi, imphash, şüpheli API'ler, derlenme tarihi, sürüm bilgisi.
- Strings: URL, IP, kayıt defteri yolları. Arşiv içeriği (içindekiler de taranır), Office makroları, PDF JavaScript.
- ClamAV + YARA sonuçları; VirusTotal tablosu (motor başına sonuç, x/70).
- VirusTotal: önce sadece hash; dosya yalnızca kullanıcı onayıyla yüklenir. Tam taramada şüpheli dosyaların sadece hash'i sorgulanır. API anahtarı ilk açılışta sorulur, DPAPI ile saklanır; yoksa VT özellikleri kapalı, gerisi çalışır.
- Sürükle-bırak; sağ tık "VirusScanner ile tara" (Ayarlar'dan açılıp kapatılır).
- Sandbox (dinamik analiz) v1'de yok.

## Karar mantığı (S20, S21)
- Zararlı: ClamAV, MSRT, KVRT, HitmanPro veya AdwCleaner tespiti; ya da VirusTotal ≥ 5 motor.
- Şüpheli: VirusTotal 1–4 motor; YARA eşleşmesi; ya da sezgiseller (imzasız + yüksek entropi + şüpheli API'ler birleşimi, uzantı uyuşmazlığı, Temp/AppData'dan başlangıçta çalışan imzasız exe).
- Uzantı uyuşmazlığı: belge/resim/arşiv kılığındaki program 3 puan, diğer uzantılar (.asi, .tmp, .sfx) 1 puan. Çift uzantılı .lnk yalnızca gerçek bir kısayolsa sayılır.
- VirusTotal'da ≥ 50 motor "bulunamadı" derse (0 zararlı, 0 şüpheli) YARA ve sezgisel şüphe düşer; kesin motor tespiti düşmez.
- Temiz: hiçbiri.
- Rapor her zaman gerekçeyi yazar. İmzalı dosyalar atlanmaz, sadece sezgisel puanı düşer.
- Klasör/hash hariç tutma listesi; "yanlış pozitif" işaretlenen dosyanın hash'i eklenir.

## Tehdit bulununca (S4, S19, S22)
- Rapor + kullanıcının seçtiği öğeler karantinaya. Otomatik silme yok.
- Karantina: şifrelenip `quarantine\`'e taşınır (sabit anahtar; amaç çalıştırılamaması), metadata: orijinal yol, hash, tarih, tespit adı, dosya izinleri. Geri yükle / kalıcı sil (her seferinde onay). Otomatik silinmez.
- Çalışan zararlı süreç onayla sonlandırılır; kritik Windows süreçleri (csrss, lsass vb.) asla.
- Kayıt defteri/servis kaldırma tek tek onayla.

## Raporlar (S16)
- Her tarama HTML + JSON olarak `reports\`'a. Geçmiş sekmesi; iki taramayı karşılaştırma (yeni çıkanlar, özellikle kalıcılık).

## Arayüz (S18)
- Sol menü: Pano, Sistem Taraması, Dosya Analizi, Ağ, Karantina, Geçmiş, Ayarlar. Açık/koyu tema Windows'u takip eder.

## Ortam (kuruldu)
- .NET SDK 10.0.404; YARA 4.6.0 (`yara64.exe`, WinGet Packages klasörü, kullanıcı PATH'inde); ClamAV 1.5.4 taşınabilir (`%LOCALAPPDATA%\Programs\clamav-1.5.4.win.x64`, `freshclam.conf` hazır, PATH'te); nmap 7.993 + Npcap.
- Kullanıcının tarayıcıları: `C:\Users\Bora\Desktop\Programs\- Utilities\Usefull Programs\Scanners\` (MSRT 5.128, AdwCleaner, ESET Online Scanner, HitmanPro 3.8, Housecall).
- Defender bu makinede kaldırılmış; gerçek zamanlı koruma yok.
