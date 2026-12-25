-- REQ-FW-005: source port on firewall rules (alongside existing destination port).
-- +goose Up
ALTER TABLE fw_rules
    ADD COLUMN sport_kind TEXT NOT NULL DEFAULT 'any' CHECK (sport_kind IN ('any', 'port', 'group')),
    ADD COLUMN sport_value TEXT NOT NULL DEFAULT '',
    ADD COLUMN sport_group_id UUID REFERENCES fw_port_groups(id) ON DELETE RESTRICT;

-- +goose Down
ALTER TABLE fw_rules
    DROP COLUMN IF EXISTS sport_group_id,
    DROP COLUMN IF EXISTS sport_value,
    DROP COLUMN IF EXISTS sport_kind;
