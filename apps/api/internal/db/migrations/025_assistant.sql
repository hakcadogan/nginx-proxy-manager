-- REQ-DATA-009 — assistant settings; API key is not stored here
-- +goose Up
INSERT INTO platform_settings (key, value) VALUES
    ('assistant_enabled', 'false'),
    ('assistant_base_url', ''),
    ('assistant_model', ''),
    ('assistant_context', 'counts')
ON CONFLICT (key) DO NOTHING;

-- +goose Down
DELETE FROM platform_settings WHERE key IN (
    'assistant_enabled', 'assistant_base_url', 'assistant_model', 'assistant_context'
);
