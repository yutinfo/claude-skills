// Package store is the PostgreSQL data access layer.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

var ErrNotFound = errors.New("store: not found")

type Store struct {
	db *sql.DB
}

func New(db *sql.DB) *Store {
	return &Store{db: db}
}

type Account struct {
	ID           int64
	OwnerID      int64
	BalanceCents int64
	Currency     string
}

// GetAccount returns the account with the given id, or ErrNotFound.
func (s *Store) GetAccount(ctx context.Context, id int64) (Account, error) {
	const q = `SELECT id, owner_id, balance_cents, currency FROM accounts WHERE id = $1`

	var a Account
	err := s.db.QueryRowContext(ctx, q, id).Scan(&a.ID, &a.OwnerID, &a.BalanceCents, &a.Currency)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	if err != nil {
		return Account{}, fmt.Errorf("get account %d: %w", id, err)
	}
	return a, nil
}
