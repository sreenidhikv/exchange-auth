package email

import (
	"context"
	"log/slog"
)

// Sender sends outbound emails. Swap LogSender for an SMTP/API implementation later.
type Sender interface {
	SendEmailVerificationOTP(ctx context.Context, toEmail, firstName, otpCode string) error
	SendSuspiciousRegistrationAlert(ctx context.Context, toEmail, firstName, userID string) error
}

// LogSender writes the OTP to logs for local development only.
type LogSender struct {
	logger *slog.Logger
}

func NewLogSender(logger *slog.Logger) *LogSender {
	return &LogSender{logger: logger}
}

func (sender *LogSender) SendEmailVerificationOTP(
	ctx context.Context,
	toEmail, firstName, otpCode string,
) error {
	sender.logger.Info("email verification OTP dispatched",
		"to", toEmail,
		"first_name", firstName,
		"otp", otpCode,
	)
	return nil
}

func (sender *LogSender) SendSuspiciousRegistrationAlert(
	ctx context.Context,
	toEmail, firstName, userID string,
) error {
	sender.logger.Info("suspicious registration email dispatched",
		"to", toEmail,
		"first_name", firstName,
		"user_id", userID,
		"template", "suspiciousRegistrationAlert",
	)
	return nil
}
