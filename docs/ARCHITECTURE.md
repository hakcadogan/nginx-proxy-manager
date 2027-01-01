# ARCHITECTURE.md — Nginx Security Platform

**Versiyon:** 1.0.0  
**Durum:** Planlama  
**İlgili:** `docs/REQUIREMENTS.md`, `docs/SECURITY.md`

## 1. Hedef mimari özeti

Self-hosted platform; **kontrol düzlemi** (API + UI + DB) ile **veri düzlemi** (Nginx + WAF + bouncer) ayrılır. Operatör paneli üzerinden proxy, SSL, LB, WAF ve IDS politikaları yönetilir; nginx konfigürasyonu bildirimsel modelden üretilir, doğrulanır, sürümlenir ve güvenli reload/rollback ile uygulanır.

```
                    ┌─────────────────────────────────────┐
                    │           Yönetim ağı                │
                    │  ┌─────────┐      ┌──────────────┐  │
 Operatör ─────────►│  │ UI SPA  │─────►│  Go API      │  │
                    │  └─────────┘      │  (control)   │  │
                    │                   └──────┬───────┘  │
                    │                          │          │
                    │              ┌───────────┼────────┐ │
                    │              ▼           ▼        ▼ │
                    │         PostgreSQL     Redis   Config│
                    │                              Agent* │
                    └─────────────────────────────────────┘
                                               │
                         sınırlı IPC / volume / API
                                               ▼
                    ┌─────────────────────────────────────┐
                    │           Veri düzlemi               │
 İnternet ─────────►│  Nginx (+ ModSecurity)              │
                    │       │                             │
                    │       ├── CrowdSec bouncer          │
                    │       ├── access/error logs ──► CrowdSec engine
                    │       └── upstream pools ──► Backends
                    └─────────────────────────────────────┘
```

\*Config Agent: Docker socket **yok**; yalnızca conf yazma + `nginx -t` + reload sinyali (veya eşdeğer kontrollü mekanizma).

## 2. Bileşenler

| Bileşen | Teknoloji | Düzlem | Görev |
|---------|-----------|--------|-------|
| `web` | React + TypeScript | Kontrol | Yönetim paneli HTTPS, i18n TR/EN |
| `api` | Go | Kontrol | REST API, RBAC, orchestration |
| `db` | PostgreSQL | Kontrol | Durum, audit, config sürümleri |
| `redis` | Redis (opsiyonel) | Kontrol | Session/cache/rate |
| `nginx` | Nginx OSS + ModSecurity v3 connector | Veri | Reverse proxy, LB, TLS terminate, WAF |
| `crowdsec` | CrowdSec | Veri/yan | IDS, karar üretimi |
| `bouncer` | CrowdSec bouncer | Veri | IP engelleme uygulama |
| `acme` | ACME istemcisi (API içi veya sidecar) | Kontrol | Sertifika yaşam döngüsü |
| `config-agent` | Küçük Go helper (tercihen) | Köprü | Validate/reload; least privilege |

## 3. Kontrol vs veri düzlemi

| Kural | Açıklama |
|-------|----------|
| Ayrı container’lar | UI/API/DB ≠ Nginx traffic path |
| Ayrı ağlar | `frontend`, `control`, `data`, `persist`; hosting SHARED için harici `proxy` (`nginx`+`api`, REQ-OPS-003) |
| Yetki sınırları | API, nginx process’ini root shell ile yönetmez |
| Secret ayrımı | TLS key’ler data volume; API secret’ları control secret |
| Başarısızlık izolasyonu | API down olsa bile mevcut nginx conf trafiği sürdürür |

## 4. Konfigürasyon yaşam döngüsü

```
Desired State (DB)
       │
       ▼
  Template Render (CFG) ──► Staging conf
       │
       ▼
  nginx -t (validate)
       │
  ┌────┴────┐
 fail      ok
  │         │
  ▼         ▼
 reject   Atomic publish
            │
            ▼
         Reload
         ┌──┴──┐
       fail   ok
         │     │
         ▼     ▼
      Rollback  Version++
      (last-good)
```

- Her başarılı apply → `REQ-CFG-004` sürüm kaydı + audit.
- Golden-file / snapshot testleri render determinizmini korur (`REQ-CFG-001`).

## 5. Load balancing (Nginx OSS gerçekleri)

| Algoritma / özellik | OSS desteği | Platform yaklaşımı |
|---------------------|-------------|-------------------|
| Round Robin | Evet (default) | `round_robin` |
| Weighted RR | Evet (`weight=`) | `weighted_round_robin` |
| Least Connections | Evet (`least_conn`) | `least_conn` |
| IP Hash | Evet (`ip_hash`) | weight/backup yok sayılır |
| Generic hash / consistent | Evet | `hash` / `hash_consistent` |
| Pasif health | Evet | `max_fails` / `fail_timeout` |
| Aktif health check | **Hayır (Plus `health_check`)** | Kontrol düzlemi HTTP probe → `down` + reload |
| Sticky cookie | Hayır (Plus) | Kapsam dışı |
| Dinamik upstream API | Hayır (Plus) | Conf regenerate + reload |
| Retry | Evet | Yapılandırılabilir `proxy_next_upstream` (+ tries/timeout); `non_idempotent` uyarı |
| İstek/hata sayaçları | stub_status / exporter | Panel: üye up/down gauge; sayaç exporter opsiyonel |

Upstream değişiklikleri conf regenerate + reload gerektirir.

## 6. SSL / ACME yaşam döngüsü

1. Issue talebi (HTTP-01 veya DNS-01).
2. HTTP-01: challenge location staging conf → validate → reload.
3. DNS-01: Cloudflare API ile TXT; token secret store’da.
4. Sertifika kaydı + host bağlama → TLS conf render → validate → reload.
5. Yenileme job: expiry eşiği (ör. 30 gün); başarısızlıkta mevcut cert korunur.
6. Private key asla audit/app log’a yazılmaz.

## 7. WAF mimarisi

- Nginx imajı: ModSecurity v3 + `ngx_http_modsecurity_module` (sürüm pin).
- OWASP CRS: dosya volume’da; paranoia DB’den üretilen overlay conf. Panel istisnaları `overlay-before.conf` ile CRS kurallarından önce ve CRS’den küçük kural kimliğiyle yüklenir (`ctl:ruleRemoveById`). Katalog `SecRuleRemoveById` ve özel kurallar CRS sonrasındaki `overlay.conf` içindedir.
- Modlar: `DetectionOnly` vs `On` (blocking).
- Audit log → parser → `security_events` (maskeleme ile).
- IP allowlist (`data`/settings → `modsec/ip-allowlist.txt`): `REMOTE_ADDR` eşleşince `ctl:ruleEngine=Off` (CRS bypass; IDS deny ayrı).
- Bad-bot UA listesi (`platform_settings` `waf_bad_bot_ua` → `modsec/bad-bots.txt`): kural 1000100 volume dosyasını okur (`REQ-RATE-012`). UA allowlist yalnızca bu kuralı atlar.

**Risk:** Connector/nginx ABI uyumsuzluğu imaj build’ini kırabilir; CI’da imaj smoke zorunlu.

## 8. CrowdSec mimarisi

- Engine: nginx access log acquisition (`REQ-IDS-002`) + host syslog/auth (`REQ-IDS-020`, `/host/var/log` RO).
- Hub RFC1918 whitelist kapalı: Docker/WSL/LAN istemcileri senaryolara girer; yalnızca loopback whitelist. Yönetim ağları `ids_protected_cidrs` ile ban dışıdır.
- Collections (varsayılan): `crowdsecurity/nginx`, `http-cve`, `sshd`.
- Bouncer: kontrol düzlemi sync → nginx `deny` (Lua bouncer yok).
- Tespit kaydı (`REQ-IDS-017`): agent allowlist YAML yazar; PID 1 süpervizör CrowdSec child’ını yeniden başlatır. Foreground `daemonize: false` iken SIGHUP kullanılmaz.
- LAPI yalnızca bouncer + API (okuma/karar) erişimine açık.
- Allow/deny listeleri hem CrowdSec hem (gerekirse) nginx `allow`/`deny` ile tutarlı tutulur.

## 9. Veri modeli (yüksek seviye)

- `users`, `roles`, `permissions`, `sessions`
- `proxy_hosts`, `locations`, `upstreams`, `upstream_members`
- Host rate: dinamik profil tüm eşleşmeyen istekleri sayar; statik profil yalnızca tanımlı yol + uzantı için ayrı `limit_req` bölgesi kullanır (`REQ-RATE-011`).
- Rate kuralları (`rate_limit_rules`, `REQ-RATE-013`): host, yol öneki ve metot eşleşmesi; sayaç IP veya header; `limit_req` boş anahtarla eşleşmeyen isteği saymaz.
- `access_lists`, `access_list_items` (NPM-style; host `access_list_id`)
- `certificates`, `certificate_bindings`
- `waf_policies`, `waf_exceptions`, `security_events`
- `ip_policies` (allow/deny/ban)
- `config_versions`, `audit_logs`
- `settings` (ACME, Cloudflare ref, feature flags)

**Access lists (REQ-PROXY-023..025):** Named allow/deny IP/CIDR lists assigned per host.
- `match_source=client` → server `allow`/`deny`/`deny all` on `$remote_addr` (after real_ip).
- `match_source=peer` → `http` `geo $realip_remote_addr` + server `if … return 403` (Cloudflare edge lock).
- Distinct from global IDS `ip_policies` and WAF ModSec IP allowlist.

## 10. Gözlemlenebilirlik

- API: structured JSON log + request_id.
- Nginx: access/error; isteğe bağlı JSON log format. Panel `/logs` dosyaları `kind=access|error|other` ile gruplar.
- Metrics: API `/metrics` + nginx exporter (P06).
- Security events: WAF + CrowdSec birleşik sorgu API’si.

## 11. Dağıtım topolojisi (Compose)

Örnek servisler: `web`, `api`, `db`, `redis`, `nginx`, `crowdsec`, `bouncer` (ve gerekirse `config-agent`).  
Host (Compose dışı): `firewall-agent` systemd binary — Linux host firewall tam yönetimi (`REQ-FW-008`, P07). Apply: `inet nsp` input/output + `docker_publish` (forward priority -10) ile Docker publish portlarını `in` kurallarına bağlar; köprü/egress serbest.

Volume’lar: `pgdata`, `redisdata`, `nginx_conf_state` (staging/ACME account), `modsec-rules`, `crowdsec-data`.

Host bind-mounts (NPM tarzı, repo kökü `data/`):

| Yol | İçerik |
|-----|--------|
| `data/logs/nginx/` | error, fallback_*, modsec_audit, `proxy_host/*.log`, `proxy_host_error/` |
| `data/logs/api/` | API JSON logları (opsiyonel) |
| `data/logs/crowdsec/` | CrowdSec log |
| `data/nginx/proxy_host/` | Üretilmiş host conf (`*.conf`) |
| `data/nginx/custom/` | NPM named includes (`root_top.conf`, `http.conf`, `server_proxy.conf`, …); allowlist; UI yok |
| `data/certs/<id>/` | Host TLS `fullchain.pem` + `privkey.pem` (`REQ-OPS-002`, `REQ-SSL-013`) |

## 12. Teknik uyumsuzluklar ve kararlar

| Konu | Gerçek | Platform kararı |
|------|--------|-----------------|
| Nginx Plus health_check | OSS’ta yok | Passive + kontrol düzlemi aktif probe |
| ModSecurity resmi nginx | Yok | Custom image + pin |
| Dynamic upstream OSS | Sınırlı | Reload tabanlı |
| CrowdSec nginx bouncer | Ek bağımlılık | P05’te tek bouncer tipi seç |
| ACME HTTP-01 | Geçici conf | Staging + rollback zorunlu |
| Docker socket | Tehlikeli | Yasak (`REQ-CFG-010`, `SECURITY.md`) |

## 13. Host firewall (P07)

```
Panel ──► API (desired state) ──► firewall-agent (host) ──► nftables|firewalld|ufw|iptables
```

- **Tam yönetim:** import mevcut kurallar → DB desired state → validate/apply; last-good snapshot ile rollback.
- **Adres ailesi:** nft IPv4 `ip saddr`/`daddr`, IPv6 `ip6 saddr`/`daddr`. IPv6 yayın portu filtresi `ip6tables` `DOCKER-USER` üzerindedir.
- API/container **netfilter çağırmaz**; Docker socket yok.
- Yazma: Admin. Nginx access list / CrowdSec deny ayrı katmanlar.

## 14. Gelecek (kapsam dışı şimdilik)

- Kubernetes Operator
- Multi-node HA control plane
- GeoDNS / anycast
- Windows/macOS host firewall

## 15. Panel asistanı (P08)

```
Panel ──► API /assistant/chat ──► maskeli okuma araçları ──► model ucu
                 │
                 └── taslak önerisi; kayıt ve apply mevcut uçlarda kalır
```

- Asistan kontrol düzlemindedir; veri düzlemine girmez.
- Model anahtarı sunucuda kalır. Araçlar allowlist okumadır; shell, Docker socket, `nft` ve config apply yoktur.
- Ayrıntı: `plans/PHASE_08_ASSISTANT.md`. Kod `IMPLEMENTED`; tarayıcı smoke açık.
