package dao

import (
	"context"
	"fmt"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// LeadDAO runs SQL against leads. No business rules.
type LeadDAO struct {
	dbPool *pgxpool.Pool
}

func NewLeadDAO(dbPool *pgxpool.Pool) *LeadDAO {
	return &LeadDAO{dbPool: dbPool}
}

// UpsertByEmail inserts or updates by email (Node findOrCreateLeadRecord).
func (leadDAO *LeadDAO) UpsertByEmail(ctx context.Context, lead *domain.Lead) error {
	if lead.ID == "" {
		lead.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	lead.UpdatedAt = now
	if lead.CreatedAt.IsZero() {
		lead.CreatedAt = now
	}

	const query = `
		INSERT INTO leads (
			id, user_id, first_name, last_name, email, country,
			referral, eid, source, status, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11, $12
		)
		ON CONFLICT (email) DO UPDATE SET
			user_id = COALESCE(EXCLUDED.user_id, leads.user_id),
			first_name = EXCLUDED.first_name,
			last_name = EXCLUDED.last_name,
			country = EXCLUDED.country,
			source = COALESCE(EXCLUDED.source, leads.source),
			status = EXCLUDED.status,
			updated_at = EXCLUDED.updated_at
	`

	var userID any
	if lead.UserID != "" {
		userID = lead.UserID
	}
	var referral any
	if lead.Referral != "" {
		referral = lead.Referral
	}
	var source any
	if lead.Source != "" {
		source = lead.Source
	}

	_, err := leadDAO.dbPool.Exec(ctx, query,
		lead.ID,
		userID,
		lead.FirstName,
		lead.LastName,
		lead.Email,
		lead.Country,
		referral,
		lead.EID,
		source,
		lead.Status,
		lead.CreatedAt,
		lead.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("upsert lead: %w", err)
	}
	return nil
}

// MarkVerifiedByEmail advances funnel status without wiping name fields.
func (leadDAO *LeadDAO) MarkVerifiedByEmail(ctx context.Context, email, userID string) error {
	const query = `
		UPDATE leads
		SET user_id = COALESCE($2::uuid, user_id),
		    status = $3,
		    updated_at = $4
		WHERE email = $1
	`
	_, err := leadDAO.dbPool.Exec(
		ctx,
		query,
		email,
		nullableUUID(userID),
		domain.LeadStatusVerified,
		time.Now().UTC(),
	)
	if err != nil {
		return fmt.Errorf("mark lead verified: %w", err)
	}
	return nil
}

func nullableUUID(value string) any {
	if value == "" {
		return nil
	}
	return value
}
