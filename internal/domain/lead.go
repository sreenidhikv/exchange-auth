package domain

import "time"

// LeadStatus mirrors Node LEAD_STATUS for the signup funnel.
const (
	LeadStatusInit             = "init"
	LeadStatusEmailVerified    = "email_verified"
	LeadStatusPhoneCaptured    = "phone_captured"
	LeadStatusPhoneOTPVerified = "phone_otp_verified"
	LeadStatusVerified         = "verified"
)

// Lead is an in-progress signup prospect (Auth DB).
type Lead struct {
	ID          string
	UserID      string // signup request token until real user exists
	FirstName   string
	LastName    string
	Email       string
	PhoneNumber string
	Country     string
	Referral    string
	EID         string
	Source      string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}
