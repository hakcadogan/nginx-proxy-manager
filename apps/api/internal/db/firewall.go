package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nginx-proxy-waf/api/internal/models"
)

func (s *Store) ListFWIPGroups(ctx context.Context) ([]models.FWIPGroup, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, description, members, created_at, updated_at
		FROM fw_ip_groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.FWIPGroup
	for rows.Next() {
		var g models.FWIPGroup
		var mem []byte
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &mem, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(mem, &g.Members)
		if g.Members == nil {
			g.Members = []string{}
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) GetFWIPGroup(ctx context.Context, id uuid.UUID) (models.FWIPGroup, error) {
	var g models.FWIPGroup
	var mem []byte
	err := s.Pool.QueryRow(ctx, `
		SELECT id, name, description, members, created_at, updated_at
		FROM fw_ip_groups WHERE id=$1`, id).Scan(
		&g.ID, &g.Name, &g.Description, &mem, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return g, ErrNotFound
	}
	if err != nil {
		return g, err
	}
	_ = json.Unmarshal(mem, &g.Members)
	if g.Members == nil {
		g.Members = []string{}
	}
	return g, nil
}

func (s *Store) CreateFWIPGroup(ctx context.Context, g models.FWIPGroup) (models.FWIPGroup, error) {
	if g.Members == nil {
		g.Members = []string{}
	}
	mem, _ := json.Marshal(g.Members)
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO fw_ip_groups (name, description, members)
		VALUES ($1,$2,$3)
		RETURNING id, name, description, members, created_at, updated_at`,
		g.Name, g.Description, mem,
	).Scan(&g.ID, &g.Name, &g.Description, &mem, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return g, err
	}
	_ = json.Unmarshal(mem, &g.Members)
	return g, nil
}

func (s *Store) UpdateFWIPGroup(ctx context.Context, g models.FWIPGroup) (models.FWIPGroup, error) {
	if g.Members == nil {
		g.Members = []string{}
	}
	mem, _ := json.Marshal(g.Members)
	err := s.Pool.QueryRow(ctx, `
		UPDATE fw_ip_groups SET name=$2, description=$3, members=$4, updated_at=now()
		WHERE id=$1
		RETURNING id, name, description, members, created_at, updated_at`,
		g.ID, g.Name, g.Description, mem,
	).Scan(&g.ID, &g.Name, &g.Description, &mem, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return g, ErrNotFound
	}
	if err != nil {
		return g, err
	}
	_ = json.Unmarshal(mem, &g.Members)
	return g, nil
}

func (s *Store) DeleteFWIPGroup(ctx context.Context, id uuid.UUID) error {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM fw_ip_groups WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListFWPortGroups(ctx context.Context) ([]models.FWPortGroup, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, description, protocol, ports, created_at, updated_at
		FROM fw_port_groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.FWPortGroup
	for rows.Next() {
		var g models.FWPortGroup
		var ports []byte
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.Protocol, &ports, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(ports, &g.Ports)
		if g.Ports == nil {
			g.Ports = []string{}
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) GetFWPortGroup(ctx context.Context, id uuid.UUID) (models.FWPortGroup, error) {
	var g models.FWPortGroup
	var ports []byte
	err := s.Pool.QueryRow(ctx, `
		SELECT id, name, description, protocol, ports, created_at, updated_at
		FROM fw_port_groups WHERE id=$1`, id).Scan(
		&g.ID, &g.Name, &g.Description, &g.Protocol, &ports, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return g, ErrNotFound
	}
	if err != nil {
		return g, err
	}
	_ = json.Unmarshal(ports, &g.Ports)
	if g.Ports == nil {
		g.Ports = []string{}
	}
	return g, nil
}

func (s *Store) CreateFWPortGroup(ctx context.Context, g models.FWPortGroup) (models.FWPortGroup, error) {
	if g.Ports == nil {
		g.Ports = []string{}
	}
	ports, _ := json.Marshal(g.Ports)
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO fw_port_groups (name, description, protocol, ports)
		VALUES ($1,$2,$3,$4)
		RETURNING id, name, description, protocol, ports, created_at, updated_at`,
		g.Name, g.Description, g.Protocol, ports,
	).Scan(&g.ID, &g.Name, &g.Description, &g.Protocol, &ports, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return g, err
	}
	_ = json.Unmarshal(ports, &g.Ports)
	return g, nil
}

func (s *Store) UpdateFWPortGroup(ctx context.Context, g models.FWPortGroup) (models.FWPortGroup, error) {
	if g.Ports == nil {
		g.Ports = []string{}
	}
	ports, _ := json.Marshal(g.Ports)
	err := s.Pool.QueryRow(ctx, `
		UPDATE fw_port_groups SET name=$2, description=$3, protocol=$4, ports=$5, updated_at=now()
		WHERE id=$1
		RETURNING id, name, description, protocol, ports, created_at, updated_at`,
		g.ID, g.Name, g.Description, g.Protocol, ports,
	).Scan(&g.ID, &g.Name, &g.Description, &g.Protocol, &ports, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return g, ErrNotFound
	}
	if err != nil {
		return g, err
	}
	_ = json.Unmarshal(ports, &g.Ports)
	return g, nil
}

func (s *Store) DeleteFWPortGroup(ctx context.Context, id uuid.UUID) error {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM fw_port_groups WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func scanFWRule(row scannable) (models.FWRule, error) {
	var r models.FWRule
	err := row.Scan(
		&r.ID, &r.Name, &r.Enabled, &r.Priority, &r.Action, &r.Direction, &r.Protocol,
		&r.SourceKind, &r.SourceValue, &r.SourceGroupID,
		&r.DestKind, &r.DestValue, &r.DestGroupID,
		&r.PortKind, &r.PortValue, &r.PortGroupID,
		&r.SportKind, &r.SportValue, &r.SportGroupID,
		&r.Interface, &r.Comment, &r.ImportedRaw, &r.CreatedAt, &r.UpdatedAt,
	)
	return r, err
}

const fwRuleCols = `id, name, enabled, priority, action, direction, protocol,
	source_kind, source_value, source_group_id,
	dest_kind, dest_value, dest_group_id,
	port_kind, port_value, port_group_id,
	sport_kind, sport_value, sport_group_id,
	interface, comment, imported_raw, created_at, updated_at`

func (s *Store) ListFWRules(ctx context.Context) ([]models.FWRule, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+fwRuleCols+` FROM fw_rules ORDER BY priority, created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.FWRule
	for rows.Next() {
		r, err := scanFWRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetFWRule(ctx context.Context, id uuid.UUID) (models.FWRule, error) {
	r, err := scanFWRule(s.Pool.QueryRow(ctx, `SELECT `+fwRuleCols+` FROM fw_rules WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func defaultFWSport(r *models.FWRule) {
	if strings.TrimSpace(r.SportKind) == "" {
		r.SportKind = "any"
	}
}

func (s *Store) CreateFWRule(ctx context.Context, r models.FWRule) (models.FWRule, error) {
	defaultFWSport(&r)
	return scanFWRule(s.Pool.QueryRow(ctx, `
		INSERT INTO fw_rules (
			name, enabled, priority, action, direction, protocol,
			source_kind, source_value, source_group_id,
			dest_kind, dest_value, dest_group_id,
			port_kind, port_value, port_group_id,
			sport_kind, sport_value, sport_group_id,
			interface, comment, imported_raw
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
		) RETURNING `+fwRuleCols,
		r.Name, r.Enabled, r.Priority, r.Action, r.Direction, r.Protocol,
		r.SourceKind, r.SourceValue, r.SourceGroupID,
		r.DestKind, r.DestValue, r.DestGroupID,
		r.PortKind, r.PortValue, r.PortGroupID,
		r.SportKind, r.SportValue, r.SportGroupID,
		r.Interface, r.Comment, r.ImportedRaw,
	))
}

// CreateFWRuleIfNameAbsent inserts only when no row with the same non-empty name exists
// (platform default seed; concurrent Status+ListRules race).
func (s *Store) CreateFWRuleIfNameAbsent(ctx context.Context, r models.FWRule) (created bool, err error) {
	defaultFWSport(&r)
	name := strings.TrimSpace(r.Name)
	if name == "" {
		_, err = s.CreateFWRule(ctx, r)
		return err == nil, err
	}
	var id uuid.UUID
	err = s.Pool.QueryRow(ctx, `
		INSERT INTO fw_rules (
			name, enabled, priority, action, direction, protocol,
			source_kind, source_value, source_group_id,
			dest_kind, dest_value, dest_group_id,
			port_kind, port_value, port_group_id,
			sport_kind, sport_value, sport_group_id,
			interface, comment, imported_raw
		)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
		WHERE NOT EXISTS (SELECT 1 FROM fw_rules WHERE name = $1)
		RETURNING id`,
		name, r.Enabled, r.Priority, r.Action, r.Direction, r.Protocol,
		r.SourceKind, r.SourceValue, r.SourceGroupID,
		r.DestKind, r.DestValue, r.DestGroupID,
		r.PortKind, r.PortValue, r.PortGroupID,
		r.SportKind, r.SportValue, r.SportGroupID,
		r.Interface, r.Comment, r.ImportedRaw,
	).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// DedupFWRulesByExactName keeps the oldest row per name for the given names (platform seed cleanup).
func (s *Store) DedupFWRulesByExactName(ctx context.Context, names []string) (int64, error) {
	if len(names) == 0 {
		return 0, nil
	}
	tag, err := s.Pool.Exec(ctx, `
		DELETE FROM fw_rules a
		USING fw_rules b
		WHERE a.name = b.name
		  AND a.name = ANY($1)
		  AND a.created_at > b.created_at`, names)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (s *Store) UpdateFWRule(ctx context.Context, r models.FWRule) (models.FWRule, error) {
	defaultFWSport(&r)
	out, err := scanFWRule(s.Pool.QueryRow(ctx, `
		UPDATE fw_rules SET
			name=$2, enabled=$3, priority=$4, action=$5, direction=$6, protocol=$7,
			source_kind=$8, source_value=$9, source_group_id=$10,
			dest_kind=$11, dest_value=$12, dest_group_id=$13,
			port_kind=$14, port_value=$15, port_group_id=$16,
			sport_kind=$17, sport_value=$18, sport_group_id=$19,
			interface=$20, comment=$21, imported_raw=$22, updated_at=now()
		WHERE id=$1
		RETURNING `+fwRuleCols,
		r.ID, r.Name, r.Enabled, r.Priority, r.Action, r.Direction, r.Protocol,
		r.SourceKind, r.SourceValue, r.SourceGroupID,
		r.DestKind, r.DestValue, r.DestGroupID,
		r.PortKind, r.PortValue, r.PortGroupID,
		r.SportKind, r.SportValue, r.SportGroupID,
		r.Interface, r.Comment, r.ImportedRaw,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	return out, err
}

func (s *Store) DeleteFWRule(ctx context.Context, id uuid.UUID) error {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM fw_rules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ApplyFWImport(ctx context.Context, deleteIDs []uuid.UUID, add []models.FWRule) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, id := range deleteIDs {
		if _, err := tx.Exec(ctx, `DELETE FROM fw_rules WHERE id=$1`, id); err != nil {
			return err
		}
	}
	for _, r := range add {
		defaultFWSport(&r)
		if strings.TrimSpace(r.ImportedRaw) == "" {
			r.ImportedRaw = "imported"
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO fw_rules (
				name, enabled, priority, action, direction, protocol,
				source_kind, source_value, source_group_id,
				dest_kind, dest_value, dest_group_id,
				port_kind, port_value, port_group_id,
				sport_kind, sport_value, sport_group_id,
				interface, comment, imported_raw
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
			r.Name, r.Enabled, r.Priority, r.Action, r.Direction, r.Protocol,
			r.SourceKind, r.SourceValue, r.SourceGroupID,
			r.DestKind, r.DestValue, r.DestGroupID,
			r.PortKind, r.PortValue, r.PortGroupID,
			r.SportKind, r.SportValue, r.SportGroupID,
			r.Interface, r.Comment, r.ImportedRaw,
		); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) ReplaceFWRules(ctx context.Context, rules []models.FWRule) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM fw_rules`); err != nil {
		return err
	}
	for _, r := range rules {
		defaultFWSport(&r)
		_, err := tx.Exec(ctx, `
			INSERT INTO fw_rules (
				name, enabled, priority, action, direction, protocol,
				source_kind, source_value, source_group_id,
				dest_kind, dest_value, dest_group_id,
				port_kind, port_value, port_group_id,
				sport_kind, sport_value, sport_group_id,
				interface, comment, imported_raw
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
			r.Name, r.Enabled, r.Priority, r.Action, r.Direction, r.Protocol,
			r.SourceKind, r.SourceValue, r.SourceGroupID,
			r.DestKind, r.DestValue, r.DestGroupID,
			r.PortKind, r.PortValue, r.PortGroupID,
			r.SportKind, r.SportValue, r.SportGroupID,
			r.Interface, r.Comment, r.ImportedRaw,
		)
		if err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) InsertFWSnapshot(ctx context.Context, backend, label, payload string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO fw_snapshots (backend, label, payload) VALUES ($1,$2,$3) RETURNING id`,
		backend, label, payload).Scan(&id)
	return id, err
}

func (s *Store) LatestFWSnapshot(ctx context.Context, label string) (backend, payload string, err error) {
	err = s.Pool.QueryRow(ctx, `
		SELECT backend, payload FROM fw_snapshots WHERE label=$1
		ORDER BY created_at DESC LIMIT 1`, label).Scan(&backend, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return
}
