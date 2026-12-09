package repository

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/dao"
	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/google/uuid"
)

// DeviceRepository owns signup/login device persistence + session binding.
type DeviceRepository interface {
	// CreateVerifiedDevice inserts a verified device for a new signup and returns it.
	CreateVerifiedDevice(ctx context.Context, userID string, details domain.DeviceDetails) (*domain.SessionDevice, error)
	// BindSession links JWT sessionId + expiry onto the device row.
	BindSession(ctx context.Context, deviceID, sessionID string, sessionExpireAt time.Time) error
}

type deviceRepository struct {
	deviceDAO *dao.DeviceDAO
}

func NewDeviceRepository(deviceDAO *dao.DeviceDAO) DeviceRepository {
	return &deviceRepository{deviceDAO: deviceDAO}
}

func (repo *deviceRepository) CreateVerifiedDevice(
	ctx context.Context,
	userID string,
	details domain.DeviceDetails,
) (*domain.SessionDevice, error) {
	deviceID := uuid.NewString()
	source := strings.TrimSpace(details.Source)
	if source == "" {
		source = "web"
	}
	deviceLabel := strings.TrimSpace(details.Device)
	if deviceLabel == "" {
		deviceLabel = source + "::" + truncate(details.UserAgent, 80)
	}
	ip := strings.TrimSpace(details.IPAddress)
	if ip == "" {
		return nil, fmt.Errorf("device: ip required")
	}

	device := &domain.SessionDevice{
		ID:          deviceID,
		UserID:      userID,
		DeviceToken: hashDeviceToken(deviceID),
		Device:      deviceLabel,
		IP:          ip,
		UserAgent:   details.UserAgent,
		Blocked:     false,
		Status:      domain.DeviceStatusVerified,
		Source:      source,
	}
	if err := repo.deviceDAO.Create(ctx, device); err != nil {
		return nil, err
	}
	return device, nil
}

func (repo *deviceRepository) BindSession(
	ctx context.Context,
	deviceID, sessionID string,
	sessionExpireAt time.Time,
) error {
	return repo.deviceDAO.BindSession(ctx, deviceID, sessionID, sessionExpireAt)
}

func hashDeviceToken(deviceID string) string {
	sum := sha256.Sum256([]byte(deviceID))
	return hex.EncodeToString(sum[:])
}

func truncate(value string, maxLen int) string {
	if len(value) <= maxLen {
		return value
	}
	return value[:maxLen]
}
