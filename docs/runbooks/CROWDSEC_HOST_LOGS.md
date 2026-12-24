# CrowdSec host log IDS (REQ-IDS-020)

SSH (ve varsa FTP daemon) brute-force / auth fail tespiti için host syslog acquisition.

## Ne yapar / ne yapmaz

| Yapılır | Yapılmaz |
|---------|----------|
| `auth.log` / `secure` → CrowdSec `sshd` senaryoları | Nmap tarzı ham port taraması (NIDS değil) |
| Karar → mevcut IDS bouncer (nginx deny / panel) | Host nftables’a otomatik yazma |
| Opsiyonel ProFTPD/vsftpd log yolları | Windows Event Log |

## Compose

`.env`:

```env
HOST_LOG_DIR=/var/log
# CROWDSEC_COLLECTIONS=crowdsecurity/nginx crowdsecurity/http-cve crowdsecurity/sshd
```

`deploy/crowdsec/acquis.yaml` üç kaynak içerir: nginx access, host syslog, opsiyonel FTP log.

```bash
cd deploy && docker compose up -d --build crowdsec
docker compose exec crowdsec cscli collections list
docker compose exec crowdsec cscli metrics
```

`crowdsecurity/sshd` listede olmalı. Hub CDN 403 ise volume’da eski hub cache kullanılır veya lab’de geçici online hub gerekir.

## WSL / lab

WSL’de çoğu zaman `/var/log/auth.log` yoktur veya sshd Windows tarafındadır — senaryolar idle kalır (zararsız). Gerçek Linux host’ta OpenSSH `auth.log`/`secure` doldurur.

## Whitelist

CrowdSec hub `crowdsecurity/whitelists` RFC1918 (`10/8`, `172.16/12`, `192.168/16`) trafiğini yok sayar. NSP kenar proxy’de istemci IP’si sıkça Docker/WSL/LAN olur; bu yüzden imaj/entrypoint loopback dışında otomatik whitelist uygulamaz. Yönetim IP’lerini ban dışı tutmak için panel **korumalı CIDR** (`REQ-IDS-014`) kullanın.

## Güvenlik

- Mount **read-only**; Docker socket yok.
- Yönetim IP’leri IDS protected CIDR + firewall management guard ile korunmalı.
