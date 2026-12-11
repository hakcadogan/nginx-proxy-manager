-- REQ-PROXY-013 — Cloudflare-style HSTS / nosniff (replace basic|strict preset)
-- +goose Up
ALTER TABLE proxy_hosts
    ADD COLUMN IF NOT EXISTS hsts_max_age INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS hsts_include_subdomains BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS hsts_preload BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS nosniff BOOLEAN NOT NULL DEFAULT FALSE;

-- Migrate legacy presets before drop
UPDATE proxy_hosts SET nosniff = TRUE
    WHERE security_headers_preset IN ('basic', 'strict');
UPDATE proxy_hosts
    SET hsts_max_age = 63072000,
        hsts_include_subdomains = TRUE
    WHERE security_headers_preset = 'strict';

ALTER TABLE proxy_hosts DROP COLUMN IF EXISTS security_headers_preset;

ALTER TABLE proxy_hosts
    DROP CONSTRAINT IF EXISTS proxy_hosts_hsts_max_age_check;
ALTER TABLE proxy_hosts
    ADD CONSTRAINT proxy_hosts_hsts_max_age_check
    CHECK (hsts_max_age IN (0, 2592000, 5184000, 7776000, 10368000, 12960000, 15552000, 31536000, 63072000));

-- +goose Down
ALTER TABLE proxy_hosts DROP CONSTRAINT IF EXISTS proxy_hosts_hsts_max_age_check;

ALTER TABLE proxy_hosts
    ADD COLUMN IF NOT EXISTS security_headers_preset TEXT NOT NULL DEFAULT 'none';

UPDATE proxy_hosts SET security_headers_preset = 'strict'
    WHERE hsts_max_age > 0;
UPDATE proxy_hosts SET security_headers_preset = 'basic'
    WHERE hsts_max_age = 0 AND nosniff = TRUE;

ALTER TABLE proxy_hosts
    DROP COLUMN IF EXISTS hsts_max_age,
    DROP COLUMN IF EXISTS hsts_include_subdomains,
    DROP COLUMN IF EXISTS hsts_preload,
    DROP COLUMN IF EXISTS nosniff;
