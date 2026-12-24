# Kurulum Runbook (P01)

1. `.env.example` → `.env`, tüm secret alanlarını değiştirin.
2. `cp .env deploy/.env` (compose çalışma dizininden okur)
3. `cd deploy && docker compose up --build -d`
4. `docker compose ps` — db, redis, nginx, api, web healthy.
5. https://localhost:28080 → bootstrap token ile ilk admin. İlk açılışta panel kendinden imzalı sertifika üretir; tarayıcı uyarısı beklenen davranıştır. Güvenilir sertifika için `data/certs/_panel/fullchain.pem` ve `privkey.pem` koyun.
6. Host oluştur → Config → Validate → Apply.
7. `curl -H 'Host: your.domain' http://localhost:8088/` ile proxy’yi doğrulayın.
8. (Opsiyonel, P07) Host firewall: `sudo ./deploy/firewall-agent/install.sh` sonra `cd deploy && docker compose up -d api` — ayrıntı: [FIREWALL_AGENT.md](./FIREWALL_AGENT.md).
9. (Opsiyonel, IDS) Host SSH log: `HOST_LOG_DIR=/var/log` — [CROWDSEC_HOST_LOGS.md](./CROWDSEC_HOST_LOGS.md).
10. (Hosting SHARED) NSP = Proxy Manager: harici Docker ağı `proxy` gerekir — [HOSTING_PROXY.md](./HOSTING_PROXY.md).

## Güvenlik notları

- `BOOTSTRAP_TOKEN` yalnızca ilk kurulumda; admin oluşunca endpoint reddeder.
- PostgreSQL/Redis portları host’a publish edilmez.
- Config agent `8090` host’a publish edilmez (yalnızca control network).
- Panel `WEB_PORT` üzerinde HTTPS dinler; oturum çerezi `COOKIE_SECURE=true` ve `PUBLIC_ORIGIN=https://...` ister.
