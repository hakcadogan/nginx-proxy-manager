# Hosting SHARED — NSP as Proxy Manager (REQ-OPS-003)

Hosting paneli **SHARED** modunda siteleri `proxy` Docker ağında `<site>-web:8080` olarak yayınlar. NSP bu rolde NPM yerine geçer: `nginx` (trafik) ve `api` (upstream probe) aynı ağa bağlanır.

## Önkoşul

```bash
docker network ls | grep -E '\sproxy\s' || docker network create proxy
```

Ağ adı varsayılan `proxy`; değiştirmek için `.env`:

```
HOSTING_PROXY_NETWORK=proxy
```

## Compose

`deploy/docker-compose.yml` ağı `external: true` olarak tanımlar. Ağ yoksa `compose up` hata verir.

```bash
cd deploy && docker compose up -d
docker compose exec nginx getent hosts some-site-web   # örnek DNS
```

Hosting’in `scripts/proxy.sh connect <npm>` adımı NSP için gerekmez; bağlama compose ile yapılır.

## Panelde proxy host

| Alan | Değer |
|------|--------|
| Domain | sitenin FQDN’i |
| Upstream / Forward Host | `<site>-web` (ör. `musteri-web`) |
| Port | `8080` |
| Scheme | `http` |

DNS A/AAAA kaydı NSP host’una (80/443) işaret etmeli.

## Notlar

- Site konteynerleri host’ta `0.0.0.0` publish etmek zorunda değil; erişim `proxy` köprüsü üzerinden.
- DB/Redis `proxy` ağına eklenmez (izolasyon korunur).
- Eski NPM konteynerini `proxy` ağından çıkarın / durdurun; 80/443 çakışmasın.