# VirusScanner

Windows için tek exe'lik, isteğe bağlı çalışan bir virüs tarayıcı. Birkaç tanınmış tarama motorunu tek arayüzde birleştirir ve iki iş yapar:

- **Sistem ve ağ taraması:** Bilgisayarı ve bağlı olduğun ağı istediğin zaman tarar (MSRT, AdwCleaner, HitmanPro gibi).
- **Tek dosya analizi:** Bir dosyayı VirusTotal mantığıyla ayrıntılı inceler: hash'ler, imza, PE yapısı, içindeki URL/IP'ler, motor sonuçları.

Arka planda çalışmaz: servis, zamanlanmış görev veya gerçek zamanlı koruma yoktur. Arayüz Türkçedir; açık/koyu tema Windows'u takip eder.

> **Not:** Bu program gerçek zamanlı koruma sağlamaz. Bir antivirüsün yerine değil, yanında kullanılmak içindir.

## Özellikler

### Pano
Bütün kayıtlı taramalara bakarak durumu tek cümleyle söyler ve sıradaki işi tek düğmeyle başlatır: tara, imzaları güncelle ya da bulguları göster. Dar kapsamlı bir tarama, daha geniş bir taramanın bulgusunu gizlemez. Bir bulgu; dosya karantinaya alınınca, silinince, yanlış pozitif olarak işaretlenince ya da aynı veya daha geniş kapsamlı bir tarama onu bir daha bulmayınca kapanır.

### Sistem taraması
- **Profiller:** Şimşek (çalışan programlar, başlangıç öğeleri ve son Şimşek veya Tam taramadan beri değişen dosyalar), Hızlı (süreçler, başlangıç öğeleri, Temp/AppData/İndirilenler), Tam (tüm sabit sürücüler) ve Özel (seçilen klasör).
- **Motorlar:** ClamAV, YARA (YARA-Forge kuralları), MSRT, AdwCleaner, HitmanPro ve KVRT. Hangilerinin çalışacağı her taramada seçilir.
- **Başlangıç öğeleri:** Run anahtarları, servisler, zamanlanmış görevler, WMI ve Başlangıç klasörü listelenir; imzasızlar en üstte gösterilir.
- **Ne değişti?** Tarama bitince bir önceki taramayla karşılaştırılır: yeni bulgular, yeni veya komutu değişmiş başlangıç öğeleri kısa cümlelerle gösterilir.
- **Şimşek taramanın sınırı:** Değişmemiş eski dosyaları yeni imzalarla yeniden kontrol etmez. Pano bu yüzden 7 günde bir Hızlı tarama önerir. Karşılaştırılacak eski tarama yoksa Hızlı tarama olarak çalışır. Dış tarayıcılar bu profilde işaretli gelmez.
- **Kontrol:** Tarama duraklatılabilir ve iptal edilebilir. 200 MB üstü dosyalar sadece hash ile kontrol edilir.
- **Hız:** ClamAV'ın taradığı ve değişmemiş dosyalar 7 gün boyunca ona yeniden gönderilmez; YARA her taramada hepsine bakar. Hızlı taramada ClamAV dosya başına en fazla 30 saniye harcar (diğer profillerde 120). Sınıra takılan dosyalar temiz sayılmaz, "Taranamayanlar" listesinde gösterilir. Süreye takılanlar, sonuçlardaki isteğe bağlı "Yarım kalanları tamamla" düğmesiyle dosya başına 120 saniyeye kadar yeniden taranır; içinde çok fazla dosya olan veya çok büyük arşivlerde bu işe yaramaz. ClamAV, YARA ve dış tarayıcılar aynı anda çalışır; VirusTotal sorguları dosyalar bitince başlar.
- **VirusTotal sorusu:** Sorulacak dosya varsa küçük bir pencere dosya sayısını ve tahmini süreyi gösterip izin ister (ücretsiz anahtar dakikada 4 sorguya izin verir). Hayır dersen tarama beklemeden biter. Yakın zamanda alınmış yanıtlar yeniden sorulmadan kullanılır.
- **Taranmayanlar:** Uygulamanın çalışan exe'si ve `rules\` klasöründeki YARA kural dosyaları atlanır, çünkü kuralların kendileriyle eşleşirler.
- **Ek düğmeler:** ESET Online Scanner ve Housecall kendi pencerelerinde açılır.

### Dosya analizi
- **Temel bilgiler:** MD5/SHA1/SHA256, gerçek dosya türü, uzantı uyuşmazlığı (çift uzantı, RLO karakteri).
- **İmza:** Authenticode imzası, katalog imzaları dahil.
- **PE yapısı:** Bölümler ve entropi, imphash, şüpheli API'ler, sürüm bilgisi.
- **Kaplar:** Arşivlerin içi de taranır. Office makroları ve PDF JavaScript'i kontrol edilir.
- **İçerik:** Dosyanın içindeki URL'ler, IP adresleri ve kayıt defteri yolları çıkarılır.
- **VirusTotal:** Önce sadece hash sorulur. Dosya, ancak sen onaylarsan yüklenir.
- **Erişim:** Dosyayı pencereye sürükleyip bırakabilir ya da Explorer'da sağ tık menüsünü kullanabilirsin.

### Ağ taraması
- **Bağlantılar:** Aktif bağlantılar (hangi süreç hangi IP'ye bağlı) abuse.ch Feodo, Emerging Threats ve Spamhaus DROP listeleriyle karşılaştırılır.
- **Ele geçirilme belirtileri:** hosts dosyası, DNS, proxy ve yeni eklenen kök sertifikalar kontrol edilir.
- **Wi-Fi:** Şifreleme türü kontrol edilir; açık ağ veya WEP için uyarı verilir.
- **Yerel ağ:** nmap ile cihazlar bulunur ve riskli portlar (SMB, RDP, Telnet, VNC, UPnP) listelenir. Ağ "Genel" olarak işaretliyse önce uyarı gösterilir.

### Karar mantığı
| Karar | Ne zaman |
|---|---|
| **Zararlı** | ClamAV, MSRT, KVRT, HitmanPro veya AdwCleaner kesin tespit yaptıysa; ya da VirusTotal'da en az 5 motor tespit ettiyse |
| **Şüpheli** | VirusTotal'da 1–4 motor; bir YARA eşleşmesi; ya da sezgisel puan ≥ 3 |
| **Temiz** | Hiçbiri |

Sezgisel kontroller şunlara bakar: imzasız dosya, yüksek entropi, şüpheli API'ler, uzantı uyuşmazlığı, Temp/AppData'dan başlangıçta çalışan imzasız exe, Office makrosu, PDF içinde aktif içerik ve şifreli arşiv. Uzantı uyuşmazlığı tek başına yalnızca dosya zararsız bir belge gibi gösterilmişse yeter (`fatura.pdf` içinde exe); `.asi` veya `.tmp` gibi uzantılarda başka işaret de gerekir. Geçerli bir imza puanı düşürür ama dosya yine taranır. VirusTotal'da en az 50 motor dosyaya bakıp hiçbiri bir şey bulmadıysa, YARA eşleşmesi ve sezgisel puan dosyayı şüpheli yapmaz. Rapor her kararın gerekçesini yazar.

### Tehdit bulununca
- **Otomatik silme yok:** Hiçbir şey kendiliğinden silinmez. Dış tarayıcılar sadece tespit modunda çalışır.
- **Karantina:** Seçtiğin dosyalar şifrelenip `quarantine\` klasörüne taşınır. Oradan geri yüklenebilir veya kalıcı silinebilir; ikisi de onay ister.
- **Süreçler:** Çalışan zararlı bir süreç onayınla sonlandırılır. Kritik Windows süreçlerine (csrss, lsass vb.) asla dokunulmaz.
- **Başlangıç öğeleri:** Kayıt defteri ve servis girdileri tek tek, onayla kaldırılır. Kaldırılanlar Karantina sayfasından geri alınabilir (WMI öğeleri hariç).
- **Raporlar:** Her tarama HTML ve JSON olarak `reports\` klasörüne kaydedilir. Geçmiş sekmesi her taramanın süresini ve eksik kalıp kalmadığını gösterir; eski bir rapor uygulamada yeniden açılıp bulguları karantinaya alınabilir, iki tarama karşılaştırılabilir. Bulgular nedenine göre süzülüp topluca seçilebilir.

### Güncelleme
Uygulama açılırken son güncelleme 24 saatten eskiyse şunlar güncellenir: ClamAV imzaları, YARA-Forge kuralları ve IP listeleri. Bunlara ek olarak:
- KVRT 7 günden eskiyse resmi adresten yeniden indirilir.
- MSRT 35 günden eskiyse resmi adresten yeniden indirilir.
- İndirilen her exe'nin imzası kullanılmadan önce doğrulanır.
- Diğer tarayıcıların sürümü Pano'da gösterilir; eskiyse indirme sayfasının bağlantısı verilir.

## Güvenlik önlemleri
- `engines\` içindeki her exe, çalıştırılmadan hemen önce Authenticode imzası ve beklenen üretici (Microsoft, Malwarebytes, Sophos, Kaspersky, ESET, Trend Micro) için yeniden kontrol edilir. Bu, MSRT yerine başka bir Microsoft aracının çalışmasını da engeller.
- Başlatılan tüm alt süreçler (clamd, dış tarayıcılar), uygulama kapanınca kendiliğinden sonlanan bir Windows job object'ine bağlanır. Aynı job onları ve açtıkları süreçleri (ör. MSRT'nin `MRT.exe`'si) düşük öncelikte tutar; böylece tarama sırasında ses cızırdamaz, bilgisayar boştayken yine tüm çekirdekler kullanılır. ClamAV dosya analizinden sonra 3 dakika açık bekler (1 GB'tan fazla bellek kullanır), böylece art arda yapılan analizler imzaları yeniden yüklemez.
- Uygulama yönetici olarak çalışır. Bağlantılar ise yönetici olmayan Explorer üzerinden açılır.
- VirusTotal API anahtarı DPAPI ile şifrelenip saklanır.

## Başka bir bilgisayarda kullanım
1. Repodaki **Releases** bölümünden `VirusScanner-v<sürüm>-win-x64.zip` dosyasını indir. Repo private olduğu için GitHub hesabınla giriş yapmış olman gerekir. Exe imzasız olduğu için SmartScreen uyarısında **Ek bilgi → Yine de çalıştır** denir.
2. Zip'i istediğin bir klasöre aç ve `VirusScanner.exe`'yi çalıştır. .NET kurmak gerekmez.
3. Zip'te ClamAV ve YARA hazır gelir (`engines\clamav`, `engines\yara`). İlk açılışta uygulama kendini günceller: ClamAV imzaları (yaklaşık 110 MB), YARA kuralları, IP listeleri, MSRT ve KVRT iner.
4. nmap ve diğer dış tarayıcılar zip'te yoktur; aşağıdaki gereksinimlere bak.

Yeni bir release oluşturmak için sürümü `src\VirusScanner.App\VirusScanner.App.csproj` içindeki `<Version>` alanında yükselt, `docs\release-notes\v<sürüm>.md` dosyasını yaz ve şunu çalıştır:

```bash
powershell -ExecutionPolicy Bypass -File build-release.ps1 -Publish
```

## Gereksinimler
- Windows 10/11 x64
- [ClamAV](https://www.clamav.net/downloads) ve [YARA](https://github.com/VirusTotal/yara/releases): Release zip'inde hazır gelir. Kaynak koddan derlediğinde ise önce exe'nin yanındaki `engines\clamav` ve `engines\yara`, sonra `PATH` ve `%LOCALAPPDATA%\Programs\clamav-*` aranır.
- [nmap](https://nmap.org/download) + Npcap (sadece yerel ağ taraması için). Kurulu değilse Ağ sayfasında uyarı çıkar.
- İsteğe bağlı: bir [VirusTotal](https://www.virustotal.com) API anahtarı. İlk açılışta sorulur; anahtar yoksa VirusTotal özellikleri kapalı kalır, gerisi çalışır.
- Dış tarayıcılar (MSRT, AdwCleaner, HitmanPro, ESET Online Scanner, Housecall) exe'nin içine gömülmez. Pano'daki **Tarayıcıları içe aktar…** düğmesiyle `engines\` klasörüne kopyalanırlar; orijinallerine dokunulmaz. KVRT ve MSRT'yi uygulama kendisi indirebilir.

## Derleme
.NET 10 SDK gerekir.

```bash
dotnet test src/VirusScanner.slnx
```

```bash
dotnet publish src/VirusScanner.App -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o publish
```

Çıkan `publish\VirusScanner.exe` dosyasını proje köküne kopyala. Uygulama, çalışma klasörlerini exe'nin yanında oluşturur.

## Klasör düzeni
```
VirusScanner\
├─ VirusScanner.exe   derlenmiş uygulama (git'te yok)
├─ engines\           dış tarayıcılar
├─ rules\             YARA kuralları ve derlenmiş hali
├─ quarantine\        şifreli karantina dosyaları
├─ reports\           HTML + JSON tarama raporları
├─ data\              ayarlar, loglar, IP listeleri, VirusTotal anahtarı
├─ docs\              tasarım ve uygulama planı
└─ src\
   ├─ VirusScanner.Core\        tarama, analiz, motorlar, ağ, karantina
   ├─ VirusScanner.Core.Tests\  xUnit testleri ve gerçek log örnekleri
   └─ VirusScanner.App\         WPF arayüz
```

Çalışma klasörleri ve exe `.gitignore` ile repodan dışarıda tutulur.

## Teknoloji
C# / .NET 10, WPF (Fluent tema), CommunityToolkit.Mvvm, PeNet, xUnit v3.

## Bilinen sınırlar
- Gerçek zamanlı koruma yok, dinamik analiz (sandbox) yok.
- ClamAV ve YARA kullanıcının yazabildiği klasörlerde durduğu için imza kontrolünden geçirilemez.
- ClamAV'ın hatırladığı dosyalar `data\clean.cache` içinde durur. Yeni bir ClamAV imzası, değişmemiş bir dosyayı en fazla 7 gün geç yakalar. Her şeyi baştan taratmak için bu dosyayı sil.
- MSRT bir klasörü hedef alamaz. Özel taramada hızlı modda, sadece Tam taramada tüm diskte çalışır.
- KVRT kendi penceresinde çalışır; bulgular ve yapılan işlemler KVRT'nin kendi raporundadır.
