package dao

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// UserDAO runs SQL against the users table. No business rules.
type UserDAO struct {
	dbPool *pgxpool.Pool
}

func NewUserDAO(dbPool *pgxpool.Pool) *UserDAO {
	return &UserDAO{dbPool: dbPool}
}

func (userDAO *UserDAO) FindByEmailNormalized(ctx context.Context, emailNormalized string) (*domain.User, error) {
	const query = `
		SELECT id, email, email_normalized, password_hash, first_name, last_name,
		       account_verified, COALESCE(eid, ''), COALESCE(phone_number, ''),
		       created_at, updated_at
		FROM users
		WHERE email_normalized = $1
		LIMIT 1
	`

	var user domain.User
	err := userDAO.dbPool.QueryRow(ctx, query, emailNormalized).Scan(
		&user.ID,
		&user.Email,
		&user.EmailNormalized,
		&user.PasswordHash,
		&user.FirstName,
		&user.LastName,
		&user.AccountVerified,
		&user.EID,
		&user.PhoneNumber,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find user by email: %w", err)
	}
	return &user, nil
}

// Create inserts a user row (used by later signup steps).
func (userDAO *UserDAO) Create(ctx context.Context, user *domain.User) error {
	const query = `
		INSERT INTO users (
			id, email, email_normalized, password_hash, first_name, last_name,
			account_verified, eid, phone_number, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''),NULLIF($9,''),$10,$11)
	`
	now := time.Now().UTC()
	user.CreatedAt = now
	user.UpdatedAt = now

	_, err := userDAO.dbPool.Exec(ctx, query,
		user.ID,
		user.Email,
		user.EmailNormalized,
		user.PasswordHash,
		user.FirstName,
		user.LastName,
		user.AccountVerified,
		user.EID,
		user.PhoneNumber,
		user.CreatedAt,
		user.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("create user: %w", err)
	}
	return nil
}
