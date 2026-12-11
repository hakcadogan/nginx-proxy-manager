package db

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nginx-proxy-waf/api/internal/models"
)

func scanAccessList(row scannable) (models.AccessList, error) {
	var a models.AccessList
	err := row.Scan(
		&a.ID, &a.Name, &a.Description, &a.MatchSource, &a.Enabled, &a.CreatedAt, &a.UpdatedAt,
	)
	if a.Items == nil {
		a.Items = []models.AccessListItem{}
	}
	return a, err
}

func (s *Store) loadAccessListItems(ctx context.Context, listID uuid.UUID) ([]models.AccessListItem, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, access_list_id, directive, value, sort_order
		FROM access_list_items
		WHERE access_list_id=$1
		ORDER BY sort_order, value`, listID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.AccessListItem
	for rows.Next() {
		var it models.AccessListItem
		if err := rows.Scan(&it.ID, &it.AccessListID, &it.Directive, &it.Value, &it.SortOrder); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	if out == nil {
		out = []models.AccessListItem{}
	}
	return out, rows.Err()
}

func (s *Store) ListAccessLists(ctx context.Context) ([]models.AccessList, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, description, match_source, enabled, created_at, updated_at
		FROM access_lists ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.AccessList
	for rows.Next() {
		a, err := scanAccessList(rows)
		if err != nil {
			return nil, err
		}
		items, err := s.loadAccessListItems(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		a.Items = items
		out = append(out, a)
	}
	if out == nil {
		out = []models.AccessList{}
	}
	return out, rows.Err()
}

func (s *Store) GetAccessList(ctx context.Context, id uuid.UUID) (models.AccessList, error) {
	row := s.Pool.QueryRow(ctx, `
		SELECT id, name, description, match_source, enabled, created_at, updated_at
		FROM access_lists WHERE id=$1`, id)
	a, err := scanAccessList(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	items, err := s.loadAccessListItems(ctx, a.ID)
	if err != nil {
		return a, err
	}
	a.Items = items
	return a, nil
}

func (s *Store) replaceAccessListItems(ctx context.Context, tx pgx.Tx, listID uuid.UUID, items []models.AccessListItem) error {
	if _, err := tx.Exec(ctx, `DELETE FROM access_list_items WHERE access_list_id=$1`, listID); err != nil {
		return err
	}
	for i, it := range items {
		dir := strings.ToLower(strings.TrimSpace(it.Directive))
		val := strings.TrimSpace(it.Value)
		order := it.SortOrder
		if order == 0 {
			order = i
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO access_list_items (access_list_id, directive, value, sort_order)
			VALUES ($1,$2,$3,$4)`, listID, dir, val, order); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) CreateAccessList(ctx context.Context, a models.AccessList) (models.AccessList, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return a, err
	}
	defer tx.Rollback(ctx)

	row := tx.QueryRow(ctx, `
		INSERT INTO access_lists (name, description, match_source, enabled)
		VALUES ($1,$2,$3,$4)
		RETURNING id, name, description, match_source, enabled, created_at, updated_at`,
		a.Name, a.Description, a.MatchSource, a.Enabled)
	created, err := scanAccessList(row)
	if err != nil {
		return created, fmt.Errorf("create access_list: %w", err)
	}
	if err := s.replaceAccessListItems(ctx, tx, created.ID, a.Items); err != nil {
		return created, err
	}
	if err := tx.Commit(ctx); err != nil {
		return created, err
	}
	return s.GetAccessList(ctx, created.ID)
}

func (s *Store) UpdateAccessList(ctx context.Context, a models.AccessList) (models.AccessList, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return a, err
	}
	defer tx.Rollback(ctx)

	row := tx.QueryRow(ctx, `
		UPDATE access_lists SET name=$2, description=$3, match_source=$4, enabled=$5, updated_at=now()
		WHERE id=$1
		RETURNING id, name, description, match_source, enabled, created_at, updated_at`,
		a.ID, a.Name, a.Description, a.MatchSource, a.Enabled)
	updated, err := scanAccessList(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return updated, ErrNotFound
	}
	if err != nil {
		return updated, err
	}
	if err := s.replaceAccessListItems(ctx, tx, updated.ID, a.Items); err != nil {
		return updated, err
	}
	if err := tx.Commit(ctx); err != nil {
		return updated, err
	}
	return s.GetAccessList(ctx, updated.ID)
}

func (s *Store) DeleteAccessList(ctx context.Context, id uuid.UUID) error {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM access_lists WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
