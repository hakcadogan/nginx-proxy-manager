-- REQ-DATA-008, REQ-FW-003..007 — Linux host firewall desired state
-- +goose Up
CREATE TABLE fw_ip_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    members JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE fw_port_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'tcp'
        CHECK (protocol IN ('tcp', 'udp', 'both')),
    ports JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE fw_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    priority INTEGER NOT NULL DEFAULT 100,
    action TEXT NOT NULL CHECK (action IN ('accept', 'drop', 'reject')),
    direction TEXT NOT NULL DEFAULT 'in' CHECK (direction IN ('in', 'out', 'forward')),
    protocol TEXT NOT NULL DEFAULT 'any' CHECK (protocol IN ('any', 'tcp', 'udp', 'icmp')),
    source_kind TEXT NOT NULL DEFAULT 'any' CHECK (source_kind IN ('any', 'cidr', 'group')),
    source_value TEXT NOT NULL DEFAULT '',
    source_group_id UUID REFERENCES fw_ip_groups(id) ON DELETE RESTRICT,
    dest_kind TEXT NOT NULL DEFAULT 'any' CHECK (dest_kind IN ('any', 'cidr', 'group')),
    dest_value TEXT NOT NULL DEFAULT '',
    dest_group_id UUID REFERENCES fw_ip_groups(id) ON DELETE RESTRICT,
    port_kind TEXT NOT NULL DEFAULT 'any' CHECK (port_kind IN ('any', 'port', 'group')),
    port_value TEXT NOT NULL DEFAULT '',
    port_group_id UUID REFERENCES fw_port_groups(id) ON DELETE RESTRICT,
    interface TEXT NOT NULL DEFAULT '',
    comment TEXT NOT NULL DEFAULT '',
    imported_raw TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_fw_rules_priority ON fw_rules (priority, created_at);

CREATE TABLE fw_snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    backend TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT 'last-good',
    payload TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_fw_snapshots_created ON fw_snapshots (created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS fw_snapshots;
DROP TABLE IF EXISTS fw_rules;
DROP TABLE IF EXISTS fw_port_groups;
DROP TABLE IF EXISTS fw_ip_groups;
