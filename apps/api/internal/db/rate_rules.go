package db

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nginx-proxy-waf/api/internal/models"
)

func (s *Store) ListRateRules(ctx context.Context) ([]models.RateLimitRule, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, enabled, host_id, path_prefix, methods, characteristic, header_name,
		       requests_per_period, period_seconds, duration_seconds, created_at, updated_at
		FROM rate_limit_rules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.RateLimitRule
	for rows.Next() {
		r, err := scanRateRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetRateRule(ctx context.Context, id uuid.UUID) (models.RateLimitRule, error) {
	row := s.Pool.QueryRow(ctx, `
		SELECT id, name, enabled, host_id, path_prefix, methods, characteristic, header_name,
		       requests_per_period, period_seconds, duration_seconds, created_at, updated_at
		FROM rate_limit_rules WHERE id=$1`, id)
	r, err := scanRateRule(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) CreateRateRule(ctx context.Context, r models.RateLimitRule) (models.RateLimitRule, error) {
	if r.Methods == nil {
		r.Methods = []string{}
	}
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO rate_limit_rules (
			name, enabled, host_id, path_prefix, methods, characteristic, header_name,
			requests_per_period, period_seconds, duration_seconds
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING id, name, enabled, host_id, path_prefix, methods, characteristic, header_name,
		          requests_per_period, period_seconds, duration_seconds, created_at, updated_at`,
		r.Name, r.Enabled, r.HostID, r.PathPrefix, r.Methods, r.Characteristic, r.HeaderName,
		r.RequestsPerPeriod, r.PeriodSeconds, r.DurationSeconds,
	).Scan(&r.ID, &r.Name, &r.Enabled, &r.HostID, &r.PathPrefix, &r.Methods, &r.Characteristic, &r.HeaderName,
		&r.RequestsPerPeriod, &r.PeriodSeconds, &r.DurationSeconds, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

func (s *Store) UpdateRateRule(ctx context.Context, r models.RateLimitRule) (models.RateLimitRule, error) {
	if r.Methods == nil {
		r.Methods = []string{}
	}
	err := s.Pool.QueryRow(ctx, `
		UPDATE rate_limit_rules SET
			name=$2, enabled=$3, host_id=$4, path_prefix=$5, methods=$6, characteristic=$7, header_name=$8,
			requests_per_period=$9, period_seconds=$10, duration_seconds=$11, updated_at=now()
		WHERE id=$1
		RETURNING id, name, enabled, host_id, path_prefix, methods, characteristic, header_name,
		          requests_per_period, period_seconds, duration_seconds, created_at, updated_at`,
		r.ID, r.Name, r.Enabled, r.HostID, r.PathPrefix, r.Methods, r.Characteristic, r.HeaderName,
		r.RequestsPerPeriod, r.PeriodSeconds, r.DurationSeconds,
	).Scan(&r.ID, &r.Name, &r.Enabled, &r.HostID, &r.PathPrefix, &r.Methods, &r.Characteristic, &r.HeaderName,
		&r.RequestsPerPeriod, &r.PeriodSeconds, &r.DurationSeconds, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) DeleteRateRule(ctx context.Context, id uuid.UUID) error {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM rate_limit_rules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CountRateRules(ctx context.Context) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM rate_limit_rules`).Scan(&n)
	return n, err
}

type rateRuleScanner interface {
	Scan(dest ...any) error
}

func scanRateRule(row rateRuleScanner) (models.RateLimitRule, error) {
	var r models.RateLimitRule
	err := row.Scan(&r.ID, &r.Name, &r.Enabled, &r.HostID, &r.PathPrefix, &r.Methods, &r.Characteristic, &r.HeaderName,
		&r.RequestsPerPeriod, &r.PeriodSeconds, &r.DurationSeconds, &r.CreatedAt, &r.UpdatedAt)
	if r.Methods == nil {
		r.Methods = []string{}
	}
	return r, err
}
