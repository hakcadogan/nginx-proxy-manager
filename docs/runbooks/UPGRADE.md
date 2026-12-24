# Upgrade runbook (REQ-OPS-008, REQ-QA-006)

## Önkoşullar

- Backup alındı: `GET /api/v1/backup` → güvenli arşiv
- `docs/SECURITY.md` olay prosedürü okundu
- Lab’de kuru koşum yapıldı

## Adımlar (Compose)

1. `docker compose -f deploy/docker-compose.yml pull` (veya `build`)
2. `GET /api/v1/backup` ile kontrol düzlemi yedeği
3. `docker compose up -d --build api web nginx crowdsec` (db/redis aynı kalabilir). CrowdSec imajı agent + süpervizör içerir; yalnız api/web/nginx yenilenirse tespit kaydı `:8091` üzerinde kalır.
4. Migration API açılışında otomatik (`goose`)
5. `GET /api/v1/health` ve `GET /api/v1/version` doğrula
6. `POST /api/v1/config/validate` + `apply`
7. Smoke: panel login, bir host, WAF/IDS durumu. `docker compose exec crowdsec wget -qO- http://127.0.0.1:8091/health` → `{"ok":true}`. IDS tespit kaydı sonrası CrowdSec `RestartCount` artmamalı.

## Rollback

1. Önceki imaj tag’ine dön
2. Gerekirse `POST /api/v1/config/rollback`
3. DB şema geri alma yalnızca down migration ile; tercihen snapshot’tan restore

## Notlar

- Private key’ler backup JSON’da yoktur; sertifika dosya volume’u ayrı yedeklenmeli
- CrowdSec hub koleksiyonları image pin’i ile gelir
- İmaj pinleri: Postgres `16.16-alpine` (mevcut 16 volume; 19’a geçiş dump/restore ister), Redis `8.12.2-alpine`, CRS `4.32.0`, CrowdSec `v1.8.3`. Major DB yükseltmesi bu runbook’un parçası değildir.
- Panel HTTPS: `PUBLIC_ORIGIN=https://...`, `COOKIE_SECURE=true`; `WEB_PORT` container `443`’e map edilir. Kendi sertifikanız için `data/certs/_panel/fullchain.pem` ve `privkey.pem` koyup `web`’i yeniden başlatın.
