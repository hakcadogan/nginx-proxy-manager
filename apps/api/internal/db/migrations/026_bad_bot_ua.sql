-- REQ-RATE-012 — panel-managed bad bot UA list; seed matches the former image file
-- +goose Up
INSERT INTO platform_settings (key, value) VALUES (
    'waf_bad_bot_ua',
    '["semrush","ahrefs","majestic","dotbot","petalbot","bytespider","gptbot","ccbot","scrapy","python-requests/","curl/","wget/","nikto","sqlmap","nmap","masscan","zgrab","gobuster","dirbuster"]'
) ON CONFLICT (key) DO NOTHING;

-- +goose Down
DELETE FROM platform_settings WHERE key = 'waf_bad_bot_ua';
