-- REQ-PROXY-023..025, REQ-DATA-001 — NPM-style named access lists (per-host allow/deny)
-- +goose Up
CREATE TABLE access_lists (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    match_source TEXT NOT NULL DEFAULT 'client'
        CHECK (match_source IN ('client', 'peer')),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE access_list_items (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    access_list_id UUID NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
    directive TEXT NOT NULL CHECK (directive IN ('allow', 'deny')),
    value TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_access_list_items_list ON access_list_items (access_list_id, sort_order);

ALTER TABLE proxy_hosts
    ADD COLUMN access_list_id UUID REFERENCES access_lists(id) ON DELETE SET NULL;

CREATE INDEX idx_proxy_hosts_access_list ON proxy_hosts (access_list_id)
    WHERE deleted_at IS NULL AND access_list_id IS NOT NULL;

-- +goose Down
ALTER TABLE proxy_hosts DROP COLUMN IF EXISTS access_list_id;
DROP TABLE IF EXISTS access_list_items;
DROP TABLE IF EXISTS access_lists;
