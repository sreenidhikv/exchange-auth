package validation

import (
	"context"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/config"
	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
)

const countryBlockedMessage = "Sorry! We are not accepting new registrations from your country."

// CountrySignupValidator enforces Auth-local country allow/block + IP geo block.
// Replaces Core COUNTRY_CODES_MAP / RESTRICTED_COUNTRY_CODES / BLOCK_SIGNUP_COUNTRY_CODES.
type CountrySignupValidator struct {
	allowedCountryCodes     map[string]string
	restrictedCountryCodes  map[string]struct{}
	blockSignupCountryCodes map[string]struct{}
}

func NewCountrySignupValidator(signupConfig config.SignupConfig) *CountrySignupValidator {
	allowed := make(map[string]string, len(signupConfig.CountryCodes))
	for code, dial := range signupConfig.CountryCodes {
		allowed[strings.ToUpper(strings.TrimSpace(code))] = dial
	}

	return &CountrySignupValidator{
		allowedCountryCodes:     allowed,
		restrictedCountryCodes:  toCountrySet(signupConfig.RestrictedCountryCodes),
		blockSignupCountryCodes: toCountrySet(signupConfig.BlockSignupCountryCodes),
	}
}

func (validator *CountrySignupValidator) Name() string {
	return "country_signup"
}

func (validator *CountrySignupValidator) Validate(
	ctx context.Context,
	request dto.EmailVerificationRequest,
) error {
	countryShortName := normalizeCountry(request.User.CountryShortName)
	phoneCountryShortName := normalizeCountry(request.User.PhoneCountryShortName)

	if countryShortName != "" {
		if err := validator.validateBodyCountry(countryShortName); err != nil {
			return err
		}
	}
	if phoneCountryShortName != "" {
		if err := validator.validateBodyCountry(phoneCountryShortName); err != nil {
			return err
		}
	}

	if deviceDetails, ok := domain.DeviceDetailsFromContext(ctx); ok {
		ipCountry := normalizeCountry(deviceDetails.CountryCode)
		if ipCountry != "" && validator.isBlockedForSignup(ipCountry) {
			return domain.NewAppError(400, countryBlockedMessage, "error", domain.ErrValidation)
		}
	}

	return nil
}

func (validator *CountrySignupValidator) validateBodyCountry(countryCode string) error {
	if len(validator.allowedCountryCodes) > 0 {
		if _, ok := validator.allowedCountryCodes[countryCode]; !ok {
			return domain.NewAppError(400, "Invalid Country", "error", domain.ErrValidation)
		}
	}
	if validator.isBlockedForSignup(countryCode) {
		return domain.NewAppError(400, countryBlockedMessage, "error", domain.ErrValidation)
	}
	return nil
}

func (validator *CountrySignupValidator) isBlockedForSignup(countryCode string) bool {
	if _, restricted := validator.restrictedCountryCodes[countryCode]; restricted {
		return true
	}
	if _, blocked := validator.blockSignupCountryCodes[countryCode]; blocked {
		return true
	}
	return false
}

func toCountrySet(codes []string) map[string]struct{} {
	set := make(map[string]struct{}, len(codes))
	for _, code := range codes {
		normalized := normalizeCountry(code)
		if normalized == "" {
			continue
		}
		set[normalized] = struct{}{}
	}
	return set
}

func normalizeCountry(value string) string {
	return strings.ToUpper(strings.TrimSpace(value))
}
