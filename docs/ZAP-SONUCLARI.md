# OWASP ZAP tarama sonuçları

**Araç:** OWASP ZAP 2.16.1 (Automation Framework, komut satırı)
**Tarih:** 2 Aralık 2026
**Hedef:** BaruLab üretim derlemesi (`npm run build` + `NODE_ENV=production`, HTTPS, Helmet başlıkları), yerel test ortamı. Gerçek bir siteye tarama yapılmamıştır.
**Raporlar:** [`docs/zap/`](zap/) klasöründe (HTML ve JSON)

## Tarama kapsamı

| # | Tarama | Kimlik | Kapsam | Aktif tarama süresi |
|---|---|---|---|---|
| 1 | [Anonim](zap/zap-1-anonim.html) | Giriş yapılmamış ziyaretçi | Örümcek (75 URL), sayfalar, `/api/auth/*` (giriş, kayıt, şifre sıfırlama, doğrulama), korumalı API uçları | 15 dk 22 sn |
| 2 | [Öğrenci](zap/zap-2-ogrenci.html) | Oturum açmış öğrenci (çerez + CSRF başlığı) | Kendi talepleri, ek dosya indirme, hesap güvenliği; ayrıca yönetici/sorumlu/denetim uçlarına erişim denemesi | 2 dk 44 sn |
| 3 | [Yönetici](zap/zap-3-yonetici.html) | 2FA ile giriş yapmış sistem yöneticisi | Kullanıcı listesi/ekleme/güncelleme, talep kararı, cihazlar, denetim kaydı ve doğrulama, uyarılar, IP engelleri | 12 dk 02 sn |

Aktif tarama; SQL injection, XSS (yansıtılan/kalıcı), komut enjeksiyonu, yol geçişi (path traversal), SSRF,
XXE, CRLF, sunucu tarafı şablon enjeksiyonu, gizli dosya/dizin arama ve benzeri ZAP kurallarını çalıştırmıştır.

## Sonuç (son tarama)

| Risk | Anonim | Öğrenci | Yönetici |
|---|---|---|---|
| Yüksek (High) | 0 | 0 | 0 |
| Orta (Medium) | 0 | 0 | 0 |
| Düşük (Low) | 0 | 0 | 0 |
| Bilgilendirme (Informational) | 5 | 1 | 1 |

Bilgilendirme bulguları açık değildir; açıklamaları aşağıdadır.

## İlk taramalarda bulunan ve düzeltilen sorunlar

Tarama birkaç kez tekrarlandı. İlk turlarda çıkan bulgular kodda düzeltildi, son tur düzeltilmiş kod üzerinde yapıldı:

| Bulgu (ilk tur) | Risk | Neden oluyordu | Düzeltme |
|---|---|---|---|
| Hidden File Found (`/.hg`, `/.bzr`, `/._darcs`, `/BitKeeper`) | Orta | Tek sayfa uygulaması her adrese `200 OK` ile ana sayfayı döndürüyordu; tarayıcı bu dosyaların var olduğunu sandı | Yalnızca gerçek sayfa adresleri 200 döner, diğerleri (ör. `/.git/config`, `/.env`) **404** döner (`server/src/index.ts`) |
| Application Error Disclosure (`/api/admin/users` → 500) | Düşük | Veritabanında **başka bir anahtarla şifrelenmiş** bir öğrenci numarası vardı; AES-GCM doğrulaması başarısız olunca tüm kullanıcı listesi çöküyordu | Doğrulanamayan alan "⚠ doğrulanamadı" olarak gösterilir ve sunucu kaydına güvenlik uyarısı yazılır; liste çalışmaya devam eder (`routes/admin.ts`). Şifrelemenin değiştirilmiş veriyi **fark ettiğini** de göstermiş oldu |
| CSP: `style-src 'unsafe-inline'` | Orta | CSP satır içi stile izin veriyordu | `'unsafe-inline'` kaldırıldı. Tüm sayfalar (genel, öğrenci, yönetim) tarayıcıda açılarak CSP ihlali olmadığı doğrulandı |
| (Tarama sırasında fark edildi) CSP yazı tipi engeli | — | Vite küçük yazı tipi dosyalarını `data:` adresi olarak gömüyordu, CSP (`font-src 'self'`) bunları engelliyordu | `vite.config.ts`: `assetsInlineLimit: 0` |
| Re-examine Cache-control (API) | Bilgi | API yanıtlarında yalnız `no-store` vardı | `Cache-Control: no-store, no-cache, must-revalidate, private` + `Pragma: no-cache` |

## Kalan bilgilendirme bulguları ve değerlendirme

| Bulgu | Değerlendirme |
|---|---|
| Authentication Request Identified | ZAP giriş isteğini tanıdı; açık değil, bilgi notu. |
| Modern Web Application | Sitenin React ile yazıldığını belirtir; açık değil. |
| Information Disclosure – Suspicious Comments | Yanlış pozitif: React kütüphanesinin derlenmiş kodundaki `select` kelimesi. Gizli bilgi içeren yorum yok. |
| Re-examine Cache-control (`/`, `/giris`, `robots.txt`, `/api/labs/status`) | Bu adresler herkese açık, kişisel veri içermeyen içeriktir; tarayıcının önbelleğe alması bilinçli tercihtir. Kişisel veri dönen tüm API uçları `no-store` gönderir. |
| User Agent Fuzzer | Bilgi notu: farklı tarayıcı kimlikleriyle aynı yanıtın döndüğünü listeler. |

## Tespit mekanizmasının çalıştığının kanıtı

Son tarama turunda sistem, saldırı girişimlerini denetim kaydına yazdı ve *Yönetim → Güvenlik uyarıları* sekmesinde gösterdi:

| Olay | Seviye | Sayı |
|---|---|---|
| `authz.role_denied` (öğrencinin yönetim uçlarına erişim denemesi) | Kritik | 174 |
| `auth.login_failed_unknown` (var olmayan hesapla giriş denemesi) | Uyarı | 32 |
| `auth.login_throttled` (hız sınırına takılan giriş) | Uyarı | 15 |
| `ratelimit.block.login_ip`, `ratelimit.block.register` | Uyarı | 2 |

Tarama sonrasında `npm run audit:verify` → **"Audit log intact (1500 rows)"**: denetim kaydının hash zinciri
binlerce saldırı isteğinden sonra da bozulmadı.

![ZAP taraması sırasında oluşan güvenlik uyarıları](zap/zap-tespit-uyarilar.png)

> Tarama 127.0.0.1 adresinden yapıldığı için otomatik IP engeli bilinçli olarak devreye girmedi (yerelde yöneticinin
> kendini kilitlememesi için `IP_BLOCK_LOOPBACK=false`). IP engelinin çalıştığı otomatik testlerin 10. bölümünde
> farklı bir IP adresiyle doğrulanır.

## Sınırlar (dürüst değerlendirme)

- ZAP otomatik bir araçtır; **iş mantığı** hatalarını (ör. bir öğrencinin başka öğrencinin talebini görmesi) bulamaz.
  Bunlar `npm run test:security` içindeki 72 testle ayrıca denetlenir.
- AJAX örümceği bu ortamda tarayıcı başlatamadı; tek sayfa uygulamasının bütün sayfaları aynı `index.html` dosyasını
  döndürdüğü ve API uçları taramaya elle eklendiği için kapsam etkilenmedi.
- "Bulgu yok" sonucu, **taranan kurallar için** açık bulunmadığını gösterir; sistemin hiçbir açığı olmadığı anlamına gelmez.

## Taramayı tekrarlamak

Adımlar: [`ZAP-TESTI.md`](ZAP-TESTI.md). Kendi taramanızın raporunu bu klasöre ekleyebilirsiniz.
