-- REQ-RATE-013 — Cloudflare-style rate limit rules (match + period + counter key)
-- +goose Up
CREATE TABLE IF NOT EXISTS rate_limit_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    host_id UUID REFERENCES proxy_hosts(id) ON DELETE CASCADE,
    path_prefix TEXT NOT NULL DEFAULT '/',
    methods TEXT[] NOT NULL DEFAULT '{}',
    characteristic TEXT NOT NULL DEFAULT 'ip' CHECK (characteristic IN ('ip', 'header')),
    header_name TEXT NOT NULL DEFAULT '',
    requests_per_period INTEGER NOT NULL CHECK (requests_per_period >= 1 AND requests_per_period <= 100000),
    period_seconds INTEGER NOT NULL CHECK (period_seconds IN (10, 30, 60, 120, 300, 600)),
    duration_seconds INTEGER NOT NULL DEFAULT 60 CHECK (duration_seconds >= 1 AND duration_seconds <= 86400),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS rate_limit_rules_host_id_idx ON rate_limit_rules (host_id);

-- +goose Down
DROP TABLE IF EXISTS rate_limit_rules;
