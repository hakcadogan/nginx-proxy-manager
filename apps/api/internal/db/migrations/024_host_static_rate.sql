-- REQ-RATE-011 — static asset rate limit, separate from the host dynamic profile
-- +goose Up
ALTER TABLE proxy_hosts
    ADD COLUMN IF NOT EXISTS static_rate_limit_profile_id UUID REFERENCES rate_limit_profiles(id) ON DELETE SET NULL;

ALTER TABLE proxy_hosts
    ADD COLUMN IF NOT EXISTS static_rate_paths TEXT[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE proxy_hosts DROP COLUMN IF EXISTS static_rate_paths;
ALTER TABLE proxy_hosts DROP COLUMN IF EXISTS static_rate_limit_profile_id;
