package domain

import "errors"

var (
	ErrValidation      = errors.New("validation error")
	ErrRateLimited     = errors.New("rate limited")
	ErrInvalidPurpose  = errors.New("invalid purpose")
	ErrOperationFailed = errors.New("operation failed")
)

// AppError carries HTTP-facing code/message without leaking internals.
type AppError struct {
	Code    int
	Message string
	Status  string
	Err     error
}

func (e *AppError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}

func (e *AppError) Unwrap() error { return e.Err }

func NewAppError(code int, message, status string, err error) *AppError {
	return &AppError{Code: code, Message: message, Status: status, Err: err}
}
