# Firewall agent kurulum (REQ-OPS-010, REQ-FW-008)

Linux host binary; Docker socket **yok**. API yalnızca HTTP + token ile konuşur.

## Hızlı kurulum (önerilen)

Repo kökünden:

```bash
sudo ./deploy/firewall-agent/install.sh
cd deploy && docker compose up -d api
```

Script:

1. Binary’yi derler (veya `NSP_FIREWALL_AGENT_BIN` ile hazır binary kullanır)
2. Token üretir, `/etc/nsp/firewall-agent.env` + systemd unit kurar
3. Servisi başlatır ve health kontrol eder
4. Varsa kök / `deploy/.env` içine `FIREWALL_AGENT_URL` + `TOKEN` yazar

Panel → **Firewall** yeşil/configured görünmeli.

İlk status/rules çağrısında API, yoksa şu varsayılan **accept/in/tcp** kurallarını listeye ekler: `nsp-http` (80), `nsp-https` (443), `nsp-panel` (`WEB_PORT`, varsayılan 18080), `nsp-api` (8081, yalnızca host’ta publish edilmişse anlamlı), `nsp-firewall-agent` (8092, API→host-gateway; internete publish etmeyin). Seed sürümle tamamlanır (`fw_platform_defaults_seeded=v2`); eksik `nsp-*` adları `WHERE NOT EXISTS` ile eklenir (Status∥ListRules yarışı çift kayıt üretmez; varsa en eski satır kalır). Host’a yazmak için **Uygula** gerekir.

Hazır binary ile (Go gerekmez):

```bash
NSP_FIREWALL_AGENT_BIN=/path/to/nsp-firewall-agent sudo ./deploy/firewall-agent/install.sh
```

## Manuel (gerekirse)

```bash
cd apps/firewall-agent && go build -o nsp-firewall-agent ./cmd/agent
sudo install -m 0755 nsp-firewall-agent /usr/local/bin/nsp-firewall-agent
sudo mkdir -p /etc/nsp /var/lib/nsp/firewall
sudo cp deploy/firewall-agent/firewall-agent.env.example /etc/nsp/firewall-agent.env
# FIREWALL_AGENT_TOKEN (32+) ve HTTP_ADDR=0.0.0.0:8092
sudo chmod 600 /etc/nsp/firewall-agent.env
sudo cp deploy/firewall-agent/nsp-firewall-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now nsp-firewall-agent
```

`.env` / `deploy/.env`:

```
FIREWALL_AGENT_URL=http://host.docker.internal:8092
FIREWALL_AGENT_TOKEN=<agent ile aynı>
```

Compose `api` servisi `host.docker.internal:host-gateway` ile host’a erişir.

## İçe aktarma

**Host’tan içe aktar** sunucudaki filtre kurallarını panele kopyalar. **UFW aktifse** `ufw status` user kuralları okunur (nft dump değil). Aksi halde nft filtre zincirleri; Docker/nat/masquerade/`established`/loopback alınmaz. Adres ve port korunur. Panelde elle kaydettiğiniz kurallar silinmez. Hosta yazmak için **Uygula** gerekir (UFW hostunda NSP `inet nsp` tablosu yazar; UFW kendi kurallarını silmez).

## Yaşam döngüsü (panel / API)

| İşlem | Etki |
|-------|------|
| **Stop** | `inet nsp` tablosunu kaldırır (NSP politika kapalı; Docker bridge korunur) |
| **Start** / **Reload** | Desired state’i agent’a apply eder |
| **Restart** | Stop + Start |
| **Apply** | Start/Reload ile aynı (snapshot + apply) |
| **Rollback** | Son last-good NSP snapshot’a döner (yoksa tabloyu siler) |

## Uyarılar

- Apply yalnızca `inet nsp` tablosunu yönetir (Docker kurallarını flush etmez).
- **Docker yayınlanan portlar:** `0.0.0.0:port` DNAT sonrası `forward` yolundan gider; host `input` kuralları onları görmez. Apply iki katman yazar: (1) nft `docker_publish` (`forward` priority **-10**, port eşlemesi `ct original proto-dst` = host publish portu), (2) iptables **`DOCKER-USER`** (Docker’ın `ip filter` ACCEPT’inden önce; `--ctorigdstport`). Köprü içi + konteyner çıkışı serbest; eşleşmeyen publish `drop`. Panelde `80`/`443` vb. için `in` accept gerekir. **`nsp_active=false` iken hiçbiri yazılmaz** — panelden **Uygula** şart.
- Geç `forward` zinciri **policy accept** kalır (compose bridge kırılmasın).
- Agent varsayılanı `0.0.0.0:8092` (container erişimi için); **8092’yi internete publish etmeyin** (host listener → `input`).
- Eski agent sürümü forward `policy drop` ile Docker’ı kırabilirdi veya publish portları hiç filtrelemezdi; güncelleyin: `sudo ./deploy/firewall-agent/install.sh` sonra panelden **Uygula**.
- Acil toparlama (API unhealthy / DB timeout): `sudo nft delete table inet nsp` veya güncel agent ile Rollback.
- Production’da yönetim CIDR + SSH guard doldurun. Birden fazla IP: `37.9.203.228/32, 203.0.113.10/32`. Her CIDR için panelde SSH kabul kuralı gerekir. **Ayarları kaydet** veya Doğrula/Uygula ile DB’ye yazılır; sayfa yenilenince korunur.
- `systemctl status ufw` ≠ firewall açık. Karar `ufw status` ile: **active** ise backend `ufw` + user.rules import; **inactive** ise nftables/iptables. `*/*` satırları elenir. Uygula/Durdur `inet nsp` yazar. Agent: `sudo ./deploy/firewall-agent/install.sh` + API/web rebuild.
- firewalld: list desteklenir; structured apply henüz yok.
