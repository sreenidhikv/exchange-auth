package validation

import (
	"context"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/dto"
	"github.com/coindcx/dcx-auth-go/internal/repository"
)

// RouteRateLimitValidator enforces per-email route quota (Node: setRateLimit 10/300s).
// Runs in the validation chain after disposable (cheap local) and before service OTP work.
type RouteRateLimitValidator struct {
	registrationSessionRepository repository.RegistrationSessionRepository
}

func NewRouteRateLimitValidator(
	registrationSessionRepository repository.RegistrationSessionRepository,
) *RouteRateLimitValidator {
	return &RouteRateLimitValidator{
		registrationSessionRepository: registrationSessionRepository,
	}
}

func (validator *RouteRateLimitValidator) Name() string {
	return "route_rate_limit"
}

func (validator *RouteRateLimitValidator) Validate(
	ctx context.Context,
	request dto.EmailVerificationRequest,
) error {
	consumptionKey := strings.ToLower(strings.TrimSpace(request.User.Email))
	return validator.registrationSessionRepository.ConsumeRouteRateLimit(ctx, consumptionKey)
}
