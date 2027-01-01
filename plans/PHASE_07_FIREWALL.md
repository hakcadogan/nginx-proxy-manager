# PHASE_07_FIREWALL — Host Firewall Yönetimi (Linux)

**Durum:** `IN_PROGRESS` (kullanıcı onayı 2026-12-11)  
**Önkoşul:** P06 kapısı / production stack ayakta; control API + RBAC  
**Sonraki:** `PHASE_08_ASSISTANT` (planlandı; uygulama onayı bekliyor)  

## 1. Tasarım kararları (kilitli)

| # | Konu | Karar |
|---|------|--------|
| 1 | OS | Yalnızca **Linux** |
| 2 | Yönetim kapsamı | Host firewall’ı **tam yönetmek** (import → desired state kaynak → apply) |
| 3 | Agent | **Host binary** (`firewall-agent`); Docker socket yok |
| 4 | Yetki | Yazma yalnız **Admin**; okuma Admin (Operator okuma: isteğe bağlı, varsayılan Admin) |

## 2. Mimari özet

```
UI (/firewall) ──► API (/api/v1/firewall/*) ──► firewall-agent (host systemd)
                         │                              │
                         ▼                              ▼
                   PostgreSQL desired state      nftables | firewalld | ufw | iptables
                   + last-good snapshot          (tespit edilen backend)
```

- API container **asla** host’ta `nft`/`iptables` çalıştırmaz (`SECURITY.md`).
- Agent: token auth; allowlist endpoint’ler: `status`, `list`, `validate`, `apply`, `rollback`.
- Backend önceliği (tespit): **aktif ufw → aktif firewalld → nftables → iptables**. UFW Ubuntu’da nft üstünde çalışır; nft’yi öncelemek import’u bozuyordu.

## 3. Veri modeli (özet)

- `fw_ip_groups` — ad, açıklama, members[] (IP/CIDR)
- `fw_port_groups` — ad, protokol (tcp/udp/both), ports[] (tek/aralık)
- `fw_rules` — action, direction, source (group|cidr), dest, source port, dest port (group|spec), interface?, priority, enabled
- `fw_snapshots` — apply öncesi host dump (last-good)
- `fw_settings` — management CIDR/SSH port `platform_settings` (`fw_management_cidrs`, `fw_management_ssh_port`); agent URL/token Compose env

## 4. Görev kırılımı

| # | Görev | REQ | Durum |
|---|--------|-----|--------|
| 7.1 | Migration + modeller | DATA-008 | IMPLEMENTED |
| 7.2 | firewall-agent binary + systemd unit + token + `install.sh` | FW-008, OPS-010 | IMPLEMENTED (`set -u` ilk kurulum: token) |
| 7.3 | Backend detect + list/import | FW-001, FW-002 | IMPLEMENTED (aktif UFW önce; UFW/nft import; Docker/nat yok) |
| 7.4 | IP / port grup API | FW-003, FW-004, API-016 | IMPLEMENTED |
| 7.5 | Kural CRUD API + platform default seed (80/443/panel/api) | FW-005, API-016 | IMPLEMENTED |
| 7.6 | Validate / apply / rollback + audit | FW-006, FW-007 | IMPLEMENTED (çoklu CIDR ayarı kalıcı; nft IPv6 `ip6 saddr`/`daddr`) |
| 7.6b | Stop / start / restart / reload (NSP lifecycle) | FW-009 | IMPLEMENTED |
| 7.7 | RBAC Admin yazma | AUTH-010 | IMPLEMENTED |
| 7.8 | Panel UI (durum, gruplar, kurallar düzenle/sıra, kaynak+hedef+kaynak port, apply) | UI-014 | IMPLEMENTED |
| 7.9 | Runbook + E2E / lockout negative | OPS-010, QA-011 | IMPLEMENTED (install.sh + runbook); E2E host lab bekliyor |

## 5. Sahiplik listesi (REQ)

REQ-FW-001, REQ-FW-002, REQ-FW-003, REQ-FW-004, REQ-FW-005, REQ-FW-006, REQ-FW-007, REQ-FW-008, REQ-FW-009,  
REQ-API-016, REQ-UI-014, REQ-DATA-008, REQ-AUTH-010, REQ-OPS-010, REQ-QA-011

## 6. Kabul kapısı

- [ ] Agent host’ta çalışır; API token ile status alır
- [ ] Mevcut kurallar listelenir / import edilir
- [ ] IP ve port grupları kuralda kullanılır
- [ ] Apply başarısızsa last-good geri yüklenir
- [ ] SSH/management lockout senaryosu reddedilir veya güvenli uyarı + blok
- [ ] Operator firewall yazamaz (403)
- [ ] Docker socket kullanılmaz; API’de serbest shell yok

## 7. Riskler (aşamaya özel)

| Risk | Azaltma |
|------|---------|
| Tam yönetim native kuralları bozar | Apply öncesi zorunlu snapshot; rollback; dry-run validate |
| SSH kilidi | FW-007 management allow; apply guard |
| Backend çeşitliliği | Adapter arayüzü; ilk hedef nftables + firewalld |
| Drift (elle host değişimi) | Status’ta drift uyarısı; re-import |
| Docker publish `input` bypass | `docker_publish` early forward (-10); `in` mirror; köprü/egress accept |
| IPv6 kaynak `ip saddr` ile yazılırsa nft apply düşer | Agent IPv6 için `ip6 saddr`/`daddr`; IPv6 `DOCKER-USER` `ip6tables` |
| Panel HTTPS sonrası seed | `nsp-panel` hâlâ `WEB_PORT`; yayın container `443` TLS, host `443` veri düzlemi |

## 8. Bilinçli dışı

- Windows/macOS FW
- Privileged Docker sidecar (karar: host binary)
- Yalnız “NSP zinciri” modeli (karar: tam yönetim)
- IDS/nginx access list ile birleşik engelleme motoru
