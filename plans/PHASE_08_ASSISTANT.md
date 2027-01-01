# PHASE_08_ASSISTANT — Panel yapay zeka asistanı

**Durum:** `IN_PROGRESS` (kullanıcı kod onayı 2027-01-01; tarayıcı smoke açık)  
**Önkoşul:** P01 auth/RBAC, maskeli log/olay API’leri, dashboard stats  
**Sonraki:** —

## 1. Tasarım kararları (kilitli öneri)

| # | Konu | Karar |
|---|------|--------|
| 1 | Yer | Yalnız kontrol düzlemi. Asistan nginx, WAF, CrowdSec veya firewall veri yoluna girmez |
| 2 | Çağrı | Model çağrısı Go API içindedir. Anahtar tarayıcıya verilmez |
| 3 | Varsayılan | Kapalı. Admin açar |
| 4 | İlk kapsam | Salt okunur açıklama. Yazma, ban, apply, reload yok |
| 5 | Araçlar | Allowlist. Serbest SQL, shell, `nginx -t`, `nft` yok |
| 6 | Yazma | Asistan en fazla taslak önerir. Kayıt ve apply mevcut form ve mevcut uçlarla, kullanıcı onayından sonra |
| 7 | Sağlayıcı | OpenAI uyumlu HTTP uç. Bulut veya host üzerindeki yerel model. Model API konteynerine gömülmez |
| 8 | Bağlam | Varsayılan toplu sayılar ve maskeli özet. Ham access log, private key, token, parola yok |
| 9 | Yetki | Sohbet, kullanıcının zaten okuyabildiği veriyle sınırlı. Ayar yazma yalnız Admin. Firewall bağlamı yalnız Admin |

## 2. Mimari özet

```
Panel sohbeti ──► API POST /api/v1/assistant/chat
                      │
                      ├── RBAC + kota
                      ├── maskeli okuma araçları
                      └── model ucu (anahtar sunucuda)
                      │
                      ▼
                 cevap veya taslak önerisi
                      │
                      ▼
              kullanıcı mevcut formu kaydeder
              validate → apply → rollback aynı kalır
```

- Asistan `config-agent` veya `firewall-agent` çağırmaz.
- Docker socket yok; API’den serbest shell yok.
- API kapalıyken mevcut nginx conf trafiği sürer; asistan veri düzlemi için gerekli değildir.

## 3. Veri

- `platform_settings`: `assistant_enabled`, `assistant_base_url`, `assistant_model`, `assistant_context` (`counts` \| `masked`)
- Anahtar: secret env veya secret dosya; DB’de düz metin yok; GET yanıtında yok
- Audit: actor, zaman, araç adları, öneri var/yok; prompt saklanırsa önce maskelenir
- Sohbet geçmişi ilk sürümde zorunlu değil; saklanırsa retention gerekir

## 4. Görev kırılımı

| # | Görev | REQ | Durum |
|---|--------|-----|--------|
| 8.1 | Ayar şeması ve secret anahtar | DATA-009, OPS-011 | IMPLEMENTED |
| 8.2 | Asistan izinleri ve RBAC | AUTH-011 | IMPLEMENTED |
| 8.3 | Ayar, durum, sohbet API | API-017, AI-001, AI-002 | IMPLEMENTED |
| 8.4 | Maskeleme ve allowlist okuma araçları | AI-003, AI-004 | IMPLEMENTED |
| 8.5 | Taslak önerisi; mutasyon yok | AI-005 | IMPLEMENTED |
| 8.6 | Audit ve kota | AI-002, AI-006 | IMPLEMENTED |
| 8.7 | Panel sohbeti | UI-015 | IMPLEMENTED |
| 8.8 | Secret ve RBAC negatif testleri | QA-012 | IMPLEMENTED (birim); tarayıcı smoke açık |

## 5. Sahiplik listesi (REQ)

REQ-AI-001, REQ-AI-002, REQ-AI-003, REQ-AI-004, REQ-AI-005, REQ-AI-006,  
REQ-API-017, REQ-UI-015, REQ-AUTH-011, REQ-DATA-009, REQ-OPS-011, REQ-QA-012

## 6. Kabul kapısı

- [ ] Asistan kapalıyken sohbet ucu kapalı yanıt verir; panel çağrı yapmaz
- [ ] Anahtar GET, log ve audit içinde yoktur
- [ ] Viewer firewall bağlamı alamaz
- [ ] Prompt’a private key, token, parola ve maskesiz JWT düşmez
- [ ] Asistan host, ban, exception, config apply veya firewall apply yapamaz
- [ ] Kota aşımında 429
- [ ] Docker socket ve serbest shell yok

## 7. Riskler (aşamaya özel)

| Risk | Azaltma |
|------|---------|
| Prompt’a secret veya ham log gitmesi | Allowlist alanlar; mevcut maske; leak testi |
| Modelin yazma uydurması | Araç listesinde mutasyon yok; apply mevcut kapıda kalır |
| Dış modele operasyon verisi çıkması | Varsayılan kapalı; bağlam seviyesi; yerel uç seçeneği |
| Kota / maliyet | Kullanıcı ve günlük kota; zaman aşımı |
| Anahtarın panele sızması | Anahtar yalnız sunucu secret; UI’da yazılır, geri okunmaz |

## 8. Bilinçli dışı

- Asistanın kendi kararıyla ban, exception, config veya firewall uygulaması
- Ham nginx snippet üretip yayınlamak
- Modeli nginx request path’ine koymak
- API konteynerine yerel model ağırlıkları gömmek
- Sohbet için ayrı kimlik sistemi
