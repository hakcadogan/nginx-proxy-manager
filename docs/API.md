# API.md — Go REST API Sözleşmesi (Taslak)

**Versiyon:** 1.0.0-draft  
**Base path:** `/api/v1`  
**OpenAPI:** geliştirmede `api/openapi.yaml` (REQ-API-002) — henüz kod yok  
**Auth:** HttpOnly + Secure session cookie (`COOKIE_SECURE`); panel HTTPS üzerinden aynı origin

Bu belge uygulama öncesi **sözleşme iskeletidir**. Kesin şemalar OpenAPI’de yaşar; burada kaynak grupları, aşama eşlemesi ve güvenlik notları tutulur.

## Ortak kurallar

| Konu | Kural |
|------|-------|
| Content-Type | `application/json` |
| Hata formatı | `{ "error": { "code", "message", "details?" } }` |
| Sayfalama | `page`, `per_page` veya cursor |
| İdempotency | Kritik apply/issue için `Idempotency-Key` (P06 zorunlu, P01 önerilir) |
| Audit | Tüm mutasyonlar auditlenir |
| Secrets | Response’ta private key / raw token yok |

## Health (auth yok)

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET | `/health` | P01 | REQ-API-001 |
| GET | `/version` | P01 | REQ-API-001 |
| GET | `/metrics` | P06 | REQ-OBS-001 |
| GET | `/dashboard` | P06 | REQ-UI-010 | KPI özeti |
| GET | `/dashboard/stats` | P06 | REQ-UI-010 | Son 24 saat istek, durum kodu ve güvenlik olayı serileri |

## Auth

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| POST | `/auth/login` | P01 | REQ-API-009, REQ-AUTH-002 |
| POST | `/auth/logout` | P01 | REQ-API-009 |
| POST | `/auth/refresh` | P01 | REQ-API-009 |
| GET | `/auth/me` | P01 | REQ-AUTH-003 |
| POST | `/auth/bootstrap` | P01 | REQ-AUTH-005 |
| POST | `/auth/mfa/login` | P06 | REQ-AUTH-007 |
| POST | `/auth/mfa/enroll` | P06 | REQ-AUTH-007 | `{ secret, otpauth_url, qr_png_b64 }` |
| POST | `/auth/mfa/confirm` | P06 | REQ-AUTH-007 |
| POST | `/auth/mfa/disable` | P06 | REQ-AUTH-007 |

## Proxy hosts

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET | `/hosts` | P01 | REQ-API-003 |
| POST | `/hosts` | P01 | REQ-API-003 |
| GET | `/hosts/{id}` | P01 | REQ-API-003 |
| PATCH | `/hosts/{id}` | P01 | REQ-API-003 |
| DELETE | `/hosts/{id}` | P01 | REQ-API-003 |
| POST | `/hosts/{id}/enable` | P01 | REQ-PROXY-010 |
| POST | `/hosts/{id}/disable` | P01 | REQ-PROXY-010 |
| POST | `/hosts/{id}/probe` | P06 | REQ-PROXY-020 |

Host gövdesi (REQ-PROXY-013): `hsts_max_age` (0\|1–12 ay saniye değerleri), `hsts_include_subdomains`, `hsts_preload`, `nosniff`. HSTS conf’e yalnızca sertifika + `listen_https` + `force_https` iken yazılır. Eski `security_headers_preset` kaldırıldı.

| GET | `/access-lists` | P06 | REQ-API-015, REQ-PROXY-023 |
| POST | `/access-lists` | P06 | REQ-API-015 |
| GET | `/access-lists/{id}` | P06 | REQ-API-015 |
| PATCH | `/access-lists/{id}` | P06 | REQ-API-015 |
| DELETE | `/access-lists/{id}` | P06 | REQ-API-015 |
| GET | `/access-lists/presets/cloudflare` | P06 | REQ-PROXY-024 | peer-mode CF edge CIDRs |
| GET | `/settings/network` | P06 | REQ-PROXY-019 |
| PUT | `/settings/network` | P06 | REQ-PROXY-019 |
| GET/PUT | `/settings/logs` | P06 | REQ-OBS-006 | log rotate enabled/max_mb/keep/interval |
| POST | `/ops/log-rotate` | P06 | REQ-OBS-006 | `?force=1` — boyut aşan `*.log` döndür + nginx reopen |

## Config lifecycle

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| POST | `/config/validate` | P01 | REQ-CFG-009, REQ-API-004 |
| POST | `/config/apply` | P01 | REQ-CFG-003, REQ-API-004 |
| GET | `/config/versions` | P01 | REQ-CFG-004 | Son 30 sürüm |
| GET | `/config/versions/{id}` | P01 | REQ-CFG-004 |
| POST | `/config/rollback` | P01 | REQ-CFG-005/006 |
| GET | `/config/status` | P01 | REQ-API-004 |

## Certificates (SSL)

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET | `/certificates` | P02 | REQ-API-005 |
| POST | `/certificates/upload` | P02 | REQ-SSL-001 |
| POST | `/certificates/self-signed` | P02 | REQ-SSL-002 |
| POST | `/certificates/acme/issue` | P02 | REQ-SSL-004/005 |
| POST | `/certificates/{id}/renew` | P02 | REQ-SSL-008 |
| DELETE | `/certificates/{id}` | P02 | REQ-API-005 |

## Upstream / LB

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET/POST | `/upstreams` | P03 | REQ-API-006, REQ-LB-001 |
| GET/PATCH/DELETE | `/upstreams/{id}` | P03 | REQ-LB-001 |
| POST | `/upstreams/{id}/members` | P03 | REQ-LB-001 |
| PATCH | `/upstreams/{id}/members/{mid}` | P03 | REQ-LB-011 |
| GET | `/upstreams/{id}/health` | P03 | REQ-LB-007/008 |

## WAF

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET/PATCH | `/waf/policies` | P04 | REQ-API-007 |
| GET/POST/PATCH/DELETE | `/waf/exceptions` | P04 | REQ-WAF-007 | PATCH `{id}`: rule_id, path, arg, reason, host_id, enabled |
| GET | `/waf/crs-rules` | P04 | REQ-WAF-007 | CRS katalog; `q`/`category`/`enabled`/`page` |
| PATCH | `/waf/crs-rules/{id}` | P04 | REQ-WAF-007 | `{ "enabled": true\|false }` → SecRuleRemoveById |
| GET/PUT | `/waf/bad-bots` | P04 | REQ-RATE-012 | `{ patterns: string[] }` — kural 1000100 deny listesi; boş liste kuralı kapatır |
| GET/PUT | `/waf/ua-allowlist` | P04 | REQ-RATE-010 | `{ patterns: string[] }` — bad-bot kuralı istisnası |
| GET/PUT | `/waf/ip-allowlist` | P06 | REQ-WAF-019 | `{ entries: string[] }` — IP/CIDR; ModSec `ruleEngine=Off` |
| GET/PUT | `/waf/modsec-settings` | P04 | REQ-WAF-017 | allowlist audit/debug/body ayarları |
| GET/PUT | `/waf/custom-rules` | P04 | REQ-WAF-018 | `{ global, hosts: { host_id: text } }` |
| GET | `/waf/events` | P04 | REQ-WAF-009 | `q` (msg/uri/payload/ip), `client_ip`, `rule_id`, `domain`, `source` |
| GET | `/waf/events/{id}` | P04 | REQ-WAF-010 |

## IDS / IP policies

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET | `/ids/decisions` | P05 | REQ-IDS-009 |
| POST | `/ids/bans` | P05 | REQ-IDS-005 |
| DELETE | `/ids/bans/{id}` | P05 | REQ-IDS-008 |
| GET/POST/DELETE | `/ids/allowlist` | P05 | REQ-IDS-006 |
| GET/POST/DELETE | `/ids/denylist` | P05 | REQ-IDS-007 |
| POST | `/ids/policies/bulk-create` | P05 | REQ-IDS-018 | `{ kind, reason, ttl_hours?, ips[] }` — ortak gerekçe, tek apply |
| POST | `/ids/policies/bulk-delete` | P05 | REQ-IDS-008 | `{ "ids": ["uuid",…] }` — tek apply |
| GET | `/ids/protected` | P05 | REQ-IDS-014 | |
| PUT | `/ids/protected` | P05 | REQ-IDS-014 | `{ "protected_cidrs": "…" }` |
| GET | `/ids/detection` | P05 | REQ-IDS-017 | `{ settings, agent_ok, hints }` |
| PUT | `/ids/detection` | P05 | REQ-IDS-017 | allowlist alanlar → scenario/profile override + agent apply |
| GET/PUT | `/ids/enforcement` | P05 | REQ-IDS-019 | `active` \| `passive` — pasifte nginx deny yok |

## Rate limit profiles

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET/POST/PATCH | `/rate-limits` | P01 | REQ-RATE-001/003 |
| GET/POST/PATCH/DELETE | `/rate-rules` | P01 | REQ-RATE-013 | `{ name, enabled, host_id, path_prefix, methods, characteristic, header_name, requests_per_period, period_seconds, duration_seconds }` |

## Users / RBAC (P06 sertleştirme; okuma P01)

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET/POST | `/users` | P01/P06 | REQ-AUTH-003, REQ-UI-009 |
| PATCH/DELETE | `/users/{id}` | P06 | REQ-AUTH-003 |
| GET | `/roles` | P01 | REQ-AUTH-004 |

## Audit / logs / backup

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET | `/audit-logs` | P01 | REQ-API-010 |
| GET | `/logs` | P01 | REQ-OBS-002 | `data/logs` altındaki `*.log` / `*.log.N` listesi (`?category=&kind=access\|error\|other`); her öğede `kind` |
| GET | `/logs/tail` | P01 | REQ-OBS-002 | `?path=&lines=&q=` — son satırlar; secret redact; path traversal yok |
| GET | `/logs/access` | P01 | REQ-OBS-002 | `/logs` ile aynı (legacy alias) |
| GET | `/security-events` | P05 | REQ-OBS-003 |
| POST | `/backup` | P06 | REQ-API-014 |
| POST | `/restore` | P06 | REQ-API-014 |

## Firewall (P07 — planlandı)

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET | `/firewall/status` | P07 | REQ-FW-001 |
| GET/PUT | `/firewall/settings` | P07 | REQ-FW-007 | `management_cidrs[]`, `management_ssh_port` (kalıcı) |
| POST | `/firewall/import` | P07 | REQ-FW-002 |
| GET/POST | `/firewall/ip-groups` | P07 | REQ-FW-003 |
| PATCH/DELETE | `/firewall/ip-groups/{id}` | P07 | REQ-FW-003 |
| GET/POST | `/firewall/port-groups` | P07 | REQ-FW-004 |
| PATCH/DELETE | `/firewall/port-groups/{id}` | P07 | REQ-FW-004 |
| GET/POST | `/firewall/rules` | P07 | REQ-FW-005 | `sport_kind` / `sport_value` / `sport_group_id` kaynak port; `port_*` hedef port |
| PATCH/DELETE | `/firewall/rules/{id}` | P07 | REQ-FW-005 |
| POST | `/firewall/validate` | P07 | REQ-FW-006 |
| POST | `/firewall/apply` | P07 | REQ-FW-006 |
| POST | `/firewall/rollback` | P07 | REQ-FW-006 |
| POST | `/firewall/stop` | P07 | REQ-FW-009 |
| POST | `/firewall/start` | P07 | REQ-FW-009 |
| POST | `/firewall/restart` | P07 | REQ-FW-009 |
| POST | `/firewall/reload` | P07 | REQ-FW-009 |

Host `firewall-agent` (Compose dışı): `GET /health`, `GET /v1/status`, `GET /v1/rules`, `POST /v1/validate`, `POST /v1/apply`, `POST /v1/rollback`, `POST /v1/stop`, `POST /v1/start`, `POST /v1/restart`, `POST /v1/reload` — token zorunlu.

## Asistan (P08)

| Method | Path | Aşama | REQ |
|--------|------|-------|-----|
| GET | `/assistant/status` | P08 | REQ-AI-001 |
| GET | `/settings/assistant` | P08 | REQ-AI-001 | Anahtar dönmez |
| PUT | `/settings/assistant` | P08 | REQ-AI-001 | Yalnız Admin |
| POST | `/assistant/chat` | P08 | REQ-AI-002 | Kapalıyken reddedilir; CSRF zorunlu |

- **P08:** Sohbet allowlist okuma araçları kullanır. Yanıt secret içermez. Asistan apply çağırmaz.

## RBAC matrisi (özet)

| Kaynak | Viewer | Operator | Admin |
|--------|--------|----------|-------|
| hosts okuma | ✓ | ✓ | ✓ |
| hosts yazma | | ✓ | ✓ |
| config apply | | ✓ | ✓ |
| certificates | | ✓ | ✓ |
| waf/ids yazma | | ✓ | ✓ |
| firewall okuma | | | ✓ |
| firewall yazma / apply | | | ✓ |
| asistan sohbet | ✓ | ✓ | ✓ |
| asistan ayar yazma | | | ✓ |
| users | | | ✓ |
| backup/restore | | | ✓ |
| bootstrap | özel tek sefer | | |

## Hata kodları (örnek)

| code | HTTP | Anlam |
|------|------|-------|
| `unauthorized` | 401 | Oturum yok/geçersiz |
| `forbidden` | 403 | RBAC |
| `validation_failed` | 400 | Girdi |
| `config_invalid` | 422 | nginx -t fail |
| `reload_failed` | 409/500 | Rollback uygulandı |
| `conflict` | 409 | Versiyon çakışması |
| `rate_limited` | 429 | API koruması |

## Uygulama notları

- OpenAPI CI’da source of truth olacak; bu markdown saparsa OpenAPI kazanır (güncelleme zorunlu).
- P01 bitmeden P02+ endpoint’leri stub olarak “tamamlandı” sayılmaz.
- **P03 LB:** Host’a `upstream_id` bağlanınca tekil `upstream_host` yerine pool render edilir. Aktif health (REQ-LB-008) Plus `health_check` değildir — API worker probe eder, üyeyi `down` işaretler ve throttled apply yapar. Drain → nginx `down`. Metadata/localhost hedefler reddedilir.
- **P04 WAF:** Varsayılan global politika `DetectionOnly`. Blocking = `engine-On.conf`. Exception’lar auditlenir ve CRS öncesinde yüklenir; olay payload’ları maskelenir. JWT maskesi imzalı compact token yapısına bakar; üç parçalı host veya dosya adı maskelenmez. Plus `health_check` yok; ModSec audit JSON → `security_events`.
- **P05 IDS:** Bouncer = kontrol düzlemi nginx deny sync (Lua/firewall yok). LAPI host’a publish edilmez. Fail-closed varsayılan. Birleşik olaylar: `GET /security-events?source=waf|crowdsec`.
- **REQ-RATE-011:** Host `static_rate_limit_profile_id` ve `static_rate_paths` alır. Statik location kendi `limit_req` bölgesini kullanır; diğer istekler host profilinde kalır.
- **P07 firewall IPv6:** Kural kaynağı/hedefi IPv6 olabilir. Apply host agent’ta nft `ip6 saddr`/`ip6 daddr` üretir; API netfilter çağırmaz.
- **REQ-UI-010:** `GET /dashboard/stats` proxy access loglarından saatlik istek ve durum kodu, `security_events` tablosundan saatlik WAF/CrowdSec sayısı döner. Yanıt ham log satırı veya istemci IP içermez.
