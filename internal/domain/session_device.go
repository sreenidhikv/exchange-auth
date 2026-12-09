package domain

import "time"

// DeviceStatus mirrors Node Devices.status for signup/login devices.
const (
	DeviceStatusPending  = "pending"
	DeviceStatusVerified = "verified"
)

// SessionDevice is the persisted Auth DB device row (JWT session binding).
type SessionDevice struct {
	ID              string
	UserID          string
	DeviceToken     string
	Device          string
	IP              string
	UserAgent       string
	Blocked         bool
	Status          string
	Source          string
	SessionID       string
	LastLoggedIn    *time.Time
	LastRotated     *time.Time
	SessionExpireAt *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}
