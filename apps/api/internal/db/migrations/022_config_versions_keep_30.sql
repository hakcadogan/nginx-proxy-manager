-- +goose Up
-- REQ-CFG-004: keep and list the latest 30 config versions.
UPDATE platform_settings
SET value = '30', updated_at = now()
WHERE key = 'config_versions_retention' AND value = '50';

-- +goose Down
UPDATE platform_settings
SET value = '50', updated_at = now()
WHERE key = 'config_versions_retention' AND value = '30';
