# MASTER_PLAN.md — Nginx Security Platform

**Aktif Aşama:** `PHASE_08_ASSISTANT` (**IN_PROGRESS** — kullanıcı kod onayı 2027-01-01)  
**Önceki açık iş:** `PHASE_07_FIREWALL` host apply / E2E doğrulaması  
**Önceki:** `PHASE_06_PRODUCTION` (**GATE_PASSED** — QA-010 sign-off bekliyor)  
**Versiyon:** 1.9.1  
**Tarih:** 2026-12-11  
**Kapsam kaynağı:** `docs/REQUIREMENTS.md` (216 REQ)

## 1. Ürün hedefi

Self-hosted **Nginx Reverse Proxy + Load Balancer + Web Security Platform**: domain/proxy yönetimi, SSL yaşam döngüsü, LB, ModSecurity/CRS WAF, CrowdSec IDS/IPS, rate limiting, **Linux host firewall**, Go API, React (TR/EN) panel, PostgreSQL/(Redis), RBAC, güvenli config pipeline, Docker Compose işletimi, gözlemlenebilirlik ve yedekleme.

## 2. Aşama haritası

```
P01 MVP ──► P02 SSL ──► P03 LB ──► P04 WAF ──► P05 IDS/IPS ──► P06 Production ──► P07 Firewall ──► P08 Asistan
   │            │          │          │            │               │                  │                │
   └─ temel     └─ ACME    └─ pools   └─ ModSec    └─ CrowdSec     └─ sertleştirme    └─ host FW         └─ panel
      proxy+cfg    certs      health     CRS          bouncer         backup/E2E         agent              asistan
```

| Aşama | Dosya | Çıkış kapısı (özet) |
|-------|-------|---------------------|
| P01 | `PHASE_01_MVP.md` | Host CRUD, conf validate/apply/rollback, auth+RBAC temel, UI TR/EN, compose healthy |
| P02 | `PHASE_02_SSL.md` | HTTP-01/DNS-01, Cloudflare, manuel/self-signed/private CA, yenileme |
| P03 | `PHASE_03_LOAD_BALANCER.md` | Pool + 5 algoritma + health/failover/timeout |
| P04 | `PHASE_04_WAF.md` | ModSec+CRS, Detection/Blocking, exceptions, events |
| P05 | `PHASE_05_IDS_IPS.md` | CrowdSec+bouncer, auto/manual ban, allow/deny |
| P06 | `PHASE_06_PRODUCTION.md` | RBAC sert, metrics, backup/restore, upgrade, E2E sign-off |
| P07 | `PHASE_07_FIREWALL.md` | Linux host FW tam yönetim; host binary agent; Admin yazma |
| P08 | `PHASE_08_ASSISTANT.md` | Salt okunur panel asistanı; anahtar sunucuda; yazma yok |

## 3. Bağımlılık kuralları

- P02, P01 config pipeline (`REQ-CFG-*`) olmadan başlamaz.
- P03, P01 host modeline bağlanır; SSL opsiyonel ama HTTPS upstream P03’te.
- P04 özel nginx imajı gerektirir; P01’de düz nginx ile başlanabilir, P04’te imaj değişimi planlı migration.
- P05 log acquisition için P01 access log yollarına ihtiyaç duyar.
- P06 tüm kritik P01–P05 `VERIFIED` olmadan production checklist imzalanmaz.
- P07, P01 auth/RBAC + çalışan API ve host erişimi gerektirir; Docker socket yasak; host’ta `firewall-agent` kurulumu şart.
- P08, P01 oturum/RBAC + maskeli log/olay API’leri + dashboard stats gerektirir. P08 kodu, P07 aktifken ve ayrı onay olmadan başlamaz.

## 4. Teknik riskler (gizlenmez)

| ID | Risk | Etki | Azaltma | Aşama |
|----|------|------|---------|-------|
| RISK-01 | ModSecurity connector ↔ nginx sürüm uyumsuzluğu | WAF imajı build kırılır | Pin + CI image smoke | P04 |
| RISK-02 | Nginx OSS’ta aktif health check yok | LB beklentisi karşılanmaz | Passive + control-plane probe; dokümante | P03 |
| RISK-03 | Reload için Docker socket tuzağı | Kritik güvenlik açığı | Config agent; socket yasak | P01 |
| RISK-04 | ACME HTTP-01 conf yarışı | Sertifika fail / trafik kesici | Staging+rollback; challenge window | P02 |
| RISK-05 | DNS-01 Cloudflare token sızıntısı | Domain hijack | Secret store; scope min; leak test | P02 |
| RISK-06 | CRS false-positive | İş kırılması | Default DetectionOnly; exception UX | P04 |
| RISK-07 | CrowdSec bouncer fail-open/closed | Ya kesinti ya korumasızlık | P05’te politika seçimi + test | P05 |
| RISK-08 | Config injection (raw nginx) | RCE/proxy abuse | UI raw kapalı; FS’de yalnızca named allowlist includes + nginx -t/rollback (REQ-PROXY-021) | P01/P06 |
| RISK-09 | Upstream open proxy | SSRF/abuse | Allowlist scheme/host validation | P01/P03 |
| RISK-10 | Secret’ların loglanması | Compliance ihlali | Redaction middleware + test | P01+ |
| RISK-11 | Çok bileşenli compose karmaşıklığı | Operasyonel hata | Aşamalı servis ekleme; healthchecks | ALL |
| RISK-12 | Wildcard + HTTP-01 imkânsız | Kullanıcı karışıklığı | UI’da DNS-01 zorunluluğu | P02 |
| RISK-13 | Host bind `data/logs` + `data/nginx` izinleri (root yazımı) | Host kullanıcı düzenleyemez | Entrypoint `a+rwX`; dokümante | P01/OPS |
| RISK-14 | CrowdSec scenario override yanlış eşik | False positive ban / kaçan tarama | Allowlist alanlar + Validate; serbest YAML yok (REQ-IDS-017) | P05 |
| RISK-15 | CrowdSec LAPI machine credentials desync / CAPI 403 | Engine restart loop | Volume reset + `DISABLE_ONLINE_API=true` (lab) | P05 |
| RISK-16 | CrowdSec Docker `daemonize: false` iken SIGHUP süreci öldürür | Tespit kaydı `:8091` connection refused; ban sayaçları sıfırlanır | PID 1 süpervizör; agent `SIGUSR1` ile yalnız CrowdSec child restart; HUP yok | P05 |
| RISK-17 | Access list peer mode + missing trusted_proxies / stale CF CIDRs | Yanlış 403 veya kenar bypass | UI uyarısı; Cloudflare preset pin + doküman; trusted_proxies hatırlatması | P06 |
| RISK-18 | HSTS preload / includeSubDomains + HTTPS’siz alt domain | Alt domain erişim kaybı | UI HelpTip uyarısı; max-age=0 ile kapatma; preload yalnız includeSubDomains ile | P06 |
| RISK-19 | Host firewall tam yönetim ile SSH / panel kilidi | Host erişim kaybı | Snapshot+rollback; management CIDR/SSH guard (FW-007); dry-run | P07 |
| RISK-20 | Firewall backend çeşitliliği (nft/firewalld/ufw/iptables) | Eksik/yanlış apply | Adapter + detect; ilk hedef nftables/firewalld; belgele | P07 |
| RISK-21 | API’den host netfilter çağrısı / Docker socket | RCE / host kaçışı | Yalnız host binary agent + token allowlist (FW-008) | P07 |
| RISK-22 | Firewall agent `0.0.0.0:8092` (container erişimi) | Token brute / yanlış expose | Token zorunlu; 8092 publish etme; install runbook uyarısı | P07 |
| RISK-23 | FW apply forward/input drop Docker bridge’i keser | API↔DB 503 / stack unhealthy | nft `inet nsp` only; late forward policy accept; early `docker_publish` yalnız dış→köprü; rollback = delete table | P07 |
| RISK-24 | Host `/var/log` RO mount + sshd collection hub 403 | SSH IDS idle / hub install fail | Dokümante; COLLECTIONS env; WSL’de auth.log yoksa idle OK | P05 |
| RISK-26 | CrowdSec hub RFC1918 whitelist | Docker/WSL/LAN istemcileri hiç banlanmaz | NSP loopback-only whitelist; yönetim CIDR protected | P05 |
| RISK-25 | Docker publish portları `input` politikasını bypass eder | 0.0.0.0 yayınları herkese açık kalır | nft `docker_publish` -200 + `DOCKER-USER` jump/ctorigdstport; status `docker_user_active`; agent reinstall+Apply | P07 |
| RISK-27 | Panel HTTPS + `COOKIE_SECURE` / `PUBLIC_ORIGIN` uyumsuzluğu | Login çerezi düşer veya CSRF origin reddeder | Compose varsayılanı HTTPS; `.env` origin’i tarayıcı URL’si ile eşleştir; self-signed için tarayıcı uyarısı | P01/P06 |
| RISK-28 | CRS 4.32 / CrowdSec 1.8 / Redis 8 yükseltmesi | Kural davranışı, IDS volume veya oturum deposu kırılabilir | Pin + katalog yenileme; compose recreate sonrası health; Postgres major 16’da bırakıldı | P04/P05/P06 |
| RISK-29 | Firewall agent IPv6 kaynağı `ip saddr` yazar | nft apply 500 + rollback; IPv6 kuralı yüklenmez | IPv6 için `ip6 saddr`/`daddr`; host agent yeniden kurulmadan eski binary kalır | P07 |
| RISK-30 | Asistan prompt’una secret, ham log veya model anahtarı düşer | Kimlik ve operasyon verisi sızar | Allowlist araçlar; maskeleme; anahtar yalnız sunucu secret; leak testi | P08 |
| RISK-31 | Asistan yazma uydurup apply eder | İstenmeyen ban, exception veya firewall değişimi | Mutasyon aracı yok; taslak mevcut formda kalır; apply mevcut kapıda | P08 |
| RISK-32 | Panel bad-bot listesi boş kaydedilir | Bilinen tarayıcı/araç UA’ları 1000100 ile kesilmez | Boş liste kuralı bilinçli kapatır; varsayılanlar panelde geri yüklenebilir; değişiklik auditlenir | P04 |
| RISK-33 | Rate kuralındaki süre Cloudflare mitigation kilidi sanılır | Operatör süre bitene kadar bloğun süreceğini bekler | Süre yalnız `Retry-After`; nginx hız düşünce isteği yeniden geçirir; UI ve gereksinim notunda yazılı | P01 |

## 5. Tanım: “bitti” (Definition of Done)

Bir gereksinim yalnızca şu durumda `VERIFIED` olur:

1. Kod production path’te (mock değil).
2. Kabul kriteri karşılanmış.
3. Bağlı otomatik test yeşil **veya** kayıtlı manuel test kanıtı.
4. İlgili `PHASE_*.md` güncellenmiş.
5. Güvenlik kuralları ihlal edilmemiş.

## 6. Çalışma disiplini

Her ajan oturumu: `AGENTS.md` zorunlulukları.  
Kodlamaya geçiş: **kullanıcı onayı sonrası** ve yalnızca aktif aşama.

## 7. İzlenebilirlik

- Tüm REQ’ler → en az bir PHASE dosyasında sahiplenilir (`REQ-QA-009`).
- Bu MASTER_PLAN aşama kapılarını; PHASE dosyaları görev kırılımını tutar.
- PHASE dosyalarında sahiplik listeleri **ellipsis kullanmadan** tek tek REQ ID içerir.

## 8. Onay kapısı

**Durum:** P06 GATE_PASSED (QA-010 imza bekliyor). **P07 Firewall** planlandı (Linux, tam yönetim, host binary, Admin yazma); **aktif aşama hâlâ P06** — P07 kodu için ayrı onay gerekir.  
**P01 mimari kilitleri:**
1. Oturum: **HttpOnly cookie + CSRF** (JWT değil)
2. Config agent: **ayrı binary**, shared volume; Docker socket yok
3. Raw nginx snippet: **kapalı**
4. Redis: P01’de **zorunlu** (session store)
5. Host firewall: **firewall-agent host binary**; API’den netfilter yok (P07)

## 9. Değişiklik günlüğü

| Tarih | Not |
|-------|-----|
| 2026-12-11 | P07 Firewall planı: REQ-FW-* / API-016 / UI-014; Linux + tam yönetim + host binary + Admin yazma |
| 2026-10-22 | İlk master plan + 6 aşama + 146 REQ kataloğu |
| 2026-10-22 | Kullanıcı onayı; P01 IN_PROGRESS; oturum/cookie+CSRF, config-agent, Redis zorunlu kilitlendi |
| 2026-10-22 | P01 çekirdek implementasyon + compose smoke; E2E/CI/chaos kapıları açık |
| 2026-10-22 | P01 GATE PASSED: negatif nginx -t, chaos rollback, viewer 403, Playwright, OpenAPI CI |
| 2026-10-22 | P02 SSL: cert CRUD, TLS render, ACME client, CF/mock DNS, UI; lab gate passed |
| 2026-10-22 | P03 LB GATE_PASSED; kullanıcı onayı → P04 WAF IN_PROGRESS |
| 2026-10-22 | P04 WAF GATE_PASSED: ModSec+CRS pin, Detection/Blocking, exceptions, events UI |
| 2026-10-22 | P05 IDS IN_PROGRESS; bouncer=control-plane nginx deny sync |
| 2026-10-22 | P05 IDS GATE_PASSED: CrowdSec+acquis, ban/allow/deny, unified events |
| 2026-10-22 | P01 yeniden doğrulama: http-echo trafik, invalid conf preserve, E2E/gate PASS |
| 2026-10-22 | IDS/rate genişletme: ban history, protected CIDR, rate CRUD, method/endpoint limit, trusted-proxy gate |
| 2026-10-22 | SSL genişletme: zincir/SAN, atomik yazım+rollback, ACME ops, unused list, auto-renew worker, cipher suite, UI uyarıları |
| 2026-10-23 | REQ-IDS-017: CrowdSec tespit eşikleri UI + crowdsec-agent (scenario/profile allowlist apply) |
| 2026-10-23 | REQ-RATE-010: User-Agent allowlist (bad-bot kuralı skipAfter) + WAF UI |
| 2026-10-23 | REQ-WAF-017/018: ModSec global settings + validated custom rules (global/host) |
| 2026-10-23 | REQ-PROXY-021: NPM named custom includes (`data/nginx/custom/`, allowlist, no UI) |
| 2026-10-23 | REQ-OPS-002: host TLS bind `data/certs` (api+nginx; compat `/var/lib/nsp/certs`) |
| 2026-10-23 | REQ-IDS-019: IDS enforcement active/passive (panel toggle; passive skips nginx deny) |
| 2026-10-23 | REQ-WAF-007/UI-007: WAF sekmeli UI + CRS katalog listesi aktif/pasif (SecRuleRemoveById) |
| 2026-10-23 | REQ-PROXY-022: varsayılan 403/404/429/5xx HTML error pages (`data/nginx/error_pages/`) |
| 2026-12-11 | REQ-PROXY-022: HTTPS `default_server` + `/nsp-error/` `modsecurity off` (WAF/nginx 403 aynı HTML) |
| 2026-12-24 | REQ-AUTH-007: login MFA yalnız kurulu hesapta; enroll QR; login düz zemin |
| 2026-12-24 | REQ-OBS-002: `/logs` access/error gruplama + status/method/level filtre |
| 2026-12-24 | REQ-WAF-009: WAF olay tablosunda uzun URI taşması giderildi |
| 2026-12-24 | REQ-IDS-004: CrowdSec RFC1918 whitelist kaldırıldı; otomatik ban LAN/Docker kaynaklarında çalışır |
| 2026-12-24 | REQ-IDS-017: tespit kaydı SIGHUP ile CrowdSec’i öldürmez; süpervizör child restart, agent ayakta |
| 2026-12-24 | REQ-UI-007/008: IDS arama kutusu büyütüldü + yenile ikonu; WAF Gelişmiş Global/Özel ModSecurity sekmeleri. Tarayıcı smoke giriş engeli nedeniyle açık |
| 2026-12-24 | REQ-IDS-009: CrowdSec aynı IP için birden fazla karar üretince ban listesi IP başına tek satır |
| 2026-12-24 | REQ-AUTH-002: yönetim paneli WEB_PORT üzerinde HTTPS; oturum çerezi Secure |
| 2026-12-24 | REQ-QA-007/REQ-WAF-002/REQ-IDS-001: npm/Go/imaj pinleri güncel sürümlere çekildi (CRS 4.32.0, CrowdSec v1.8.3, Redis 8.12.2, Postgres 16.16) |
| 2026-12-24 | REQ-UI-010/REQ-CFG-004: özet kartları sadeleştirildi; config sürüm listesi son 30; LB/ACL/rate/SSL düzenle-sil ikon |
| 2026-12-26 | REQ-UI-014/REQ-FW-005: firewall kural formunda ve listesinde hedef (tümü/CIDR/IP grubu). Tarayıcı smoke giriş engeli nedeniyle açık |
| 2026-12-26 | REQ-UI-014/REQ-FW-005: kaynak port; kural formu iki satır (üst: aksiyon/yön/protokol/öncelik). Tarayıcı smoke giriş engeli nedeniyle açık |
| 2026-12-26 | REQ-UI-014: kural düzenle forma kaydırır; pasif kurallar kırmızı; kayıt sonrası Uygula uyarısı |
| 2026-12-26 | REQ-WAF-010/REQ-OBS-002: panel JWT maskesi gerçek compact token yapısına daraltıldı; üç parçalı host ve dosya adları görünür kalır |
| 2026-12-26 | REQ-WAF-007/REQ-WAF-008: panel istisnaları CRS öncesinde ve CRS’den küçük kural kimliğiyle yüklenir; 930130 phase 1 istisnası kuraldan önce çalışır |
| 2026-12-26 | REQ-WAF-008/REQ-PROXY-011: host kapsamlı WAF istisnası primary domain ile alias’ları birlikte eşler |
| 2026-12-27 | REQ-RATE-011: host statik profili ve yol listesi; CSS/JS/resim dinamik kovadan ayrılır. Tarayıcı smoke giriş engeli nedeniyle açık |
| 2026-12-31 | REQ-FW-005/006: nft apply IPv6 kaynağı `ip6 saddr` yazar; IPv6 kurallar `ip6tables` DOCKER-USER’a gider. Host agent kurulumu bekliyor |
| 2027-01-01 | REQ-UI-010: özet ekranındaki kullanıcı/üye sağlığı şeridi kaldırıldı; son 24 saat istek, durum kodu ve güvenlik olayı grafikleri eklendi. Açık panel sunucu sürümünde kaldı; tarayıcı smoke giriş engeli nedeniyle açık |
| 2027-01-01 | P08 asistan planı yazıldı: `REQ-AI-*` PLANNED. Aktif aşama P07 kaldı; kod yazılmadı |
| 2027-01-01 | P08 asistan kodu: salt okunur sohbet, maskeli bağlam, Admin ayarı. Durum IMPLEMENTED; tarayıcı smoke açık. Sunucuya yüklenmedi |
| 2027-01-01 | REQ-RATE-012: bad-bot UA listesi panelden yönetilir; kural 1000100 volume dosyasını okur. Durum IMPLEMENTED; tarayıcı smoke açık. Sunucuya yüklenmedi |
| 2027-01-01 | REQ-RATE-013: kural tabanlı rate limit; host/yol/metot, IP veya header sayacı, periyot ve 429. Durum IMPLEMENTED; tarayıcı smoke açık. Sunucuya yüklenmedi |
| 2026-10-23 | REQ-LB-008: elle disable (`admin_disabled`) health probe ile geri açılmaz |
