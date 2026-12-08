package domain

import "time"

// User is the Auth domain model (not an HTTP DTO).
type User struct {
	ID              string
	Email           string
	EmailNormalized string
	PasswordHash    string
	FirstName       string
	LastName        string
	AccountVerified bool
	EID             string
	PhoneNumber     string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}
