package dao

import (
	"context"
	"fmt"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DeviceDAO runs SQL against devices. No business rules.
type DeviceDAO struct {
	dbPool *pgxpool.Pool
}

func NewDeviceDAO(dbPool *pgxpool.Pool) *DeviceDAO {
	return &DeviceDAO{dbPool: dbPool}
}

func (deviceDAO *DeviceDAO) Create(ctx context.Context, device *domain.SessionDevice) error {
	now := time.Now().UTC()
	device.CreatedAt = now
	device.UpdatedAt = now

	const query = `
		INSERT INTO devices (
			id, user_id, device_token, device, ip, user_agent,
			blocked, status, source, session_id, last_logged_in, session_expire_at,
			created_at, updated_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,
			$7,$8,$9,$10,$11,$12,
			$13,$14
		)
	`
	_, err := deviceDAO.dbPool.Exec(ctx, query,
		device.ID,
		device.UserID,
		nullableText(device.DeviceToken),
		device.Device,
		device.IP,
		nullableText(device.UserAgent),
		device.Blocked,
		device.Status,
		device.Source,
		nullableText(device.SessionID),
		device.LastLoggedIn,
		device.SessionExpireAt,
		device.CreatedAt,
		device.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("create device: %w", err)
	}
	return nil
}

func (deviceDAO *DeviceDAO) BindSession(
	ctx context.Context,
	deviceID, sessionID string,
	sessionExpireAt time.Time,
) error {
	now := time.Now().UTC()
	const query = `
		UPDATE devices
		SET session_id = $2::uuid,
		    last_logged_in = $3,
		    session_expire_at = $4,
		    updated_at = $3
		WHERE id = $1::uuid
	`
	_, err := deviceDAO.dbPool.Exec(ctx, query, deviceID, sessionID, now, sessionExpireAt.UTC())
	if err != nil {
		return fmt.Errorf("bind device session: %w", err)
	}
	return nil
}

func nullableText(value string) any {
	if value == "" {
		return nil
	}
	return value
}
