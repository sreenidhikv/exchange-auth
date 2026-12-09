package validation

import (
	"context"
	"testing"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
	"github.com/coindcx/dcx-auth-go/internal/repository"
)

type stubRegistrationSessionRepository struct {
	routeCalls int
	routeErr   error
}

func (stub *stubRegistrationSessionRepository) ConsumeRouteRateLimit(_ context.Context, _ string) error {
	stub.routeCalls++
	return stub.routeErr
}

func (stub *stubRegistrationSessionRepository) ConsumeEmailOTPLimit(context.Context, string) error {
	return nil
}

func (stub *stubRegistrationSessionRepository) SaveEmailOTP(context.Context, string, string) error {
	return nil
}

func (stub *stubRegistrationSessionRepository) SaveRegistrationSession(context.Context, string, string) error {
	return nil
}

func (stub *stubRegistrationSessionRepository) SaveSignupDraft(context.Context, string, dto.SignupDraft) error {
	return nil
}

func (stub *stubRegistrationSessionRepository) GetRegistrationSession(context.Context, string) (string, error) {
	return "", nil
}

func (stub *stubRegistrationSessionRepository) GetSignupDraft(context.Context, string) (*dto.SignupDraft, error) {
	return nil, nil
}

func (stub *stubRegistrationSessionRepository) MatchAndConsumeEmailOTP(context.Context, string, string) error {
	return nil
}

func (stub *stubRegistrationSessionRepository) ClearSignupKeys(context.Context, string, string) error {
	return nil
}

func (stub *stubRegistrationSessionRepository) TryAcquireSuspiciousAlertCooldown(context.Context, string) (bool, error) {
	return false, nil
}

func (stub *stubRegistrationSessionRepository) StageSignupCommsEmail(context.Context, string, repository.SignupCommsEntry) error {
	return nil
}

func (stub *stubRegistrationSessionRepository) TakeSignupCommsEmail(context.Context, string) (*repository.SignupCommsEntry, error) {
	return nil, nil
}

func TestRouteRateLimitValidator(t *testing.T) {
	stubRepo := &stubRegistrationSessionRepository{
		routeErr: domain.NewAppError(429, "Maximum 10 attempts allowed in 5 minutes", "error", domain.ErrRateLimited),
	}
	validator := NewRouteRateLimitValidator(stubRepo)

	err := validator.Validate(context.Background(), dto.EmailVerificationRequest{
		User: dto.EmailVerificationUser{Email: "  Test@CoinDCX.com "},
	})
	if err == nil {
		t.Fatal("expected rate limit error")
	}
	if stubRepo.routeCalls != 1 {
		t.Fatalf("routeCalls=%d", stubRepo.routeCalls)
	}
}
