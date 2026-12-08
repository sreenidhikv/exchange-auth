package validation

import (
	"context"
	"regexp"
	"strings"
	"unicode"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
)

var (
	// Aligned with Node REGEX.NAME — letters, digits, spaces.
	namePattern = regexp.MustCompile(`^[a-zA-Z0-9\s]+$`)
	// Practical email shape; length enforced separately (Node: 5..64).
	emailPattern = regexp.MustCompile(`(?i)^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

// FieldRulesValidator tightens name / email / password beyond basic DTO tags.
type FieldRulesValidator struct{}

func NewFieldRulesValidator() *FieldRulesValidator {
	return &FieldRulesValidator{}
}

func (validator *FieldRulesValidator) Name() string {
	return "field_rules"
}

func (validator *FieldRulesValidator) Validate(
	_ context.Context,
	request dto.EmailVerificationRequest,
) error {
	userPayload := request.User

	if err := validatePersonName(userPayload.FirstName, "First name"); err != nil {
		return err
	}
	if err := validatePersonName(userPayload.LastName, "Last name"); err != nil {
		return err
	}
	if err := validateSignupEmail(userPayload.Email); err != nil {
		return err
	}
	if err := validatePasswordStrength(userPayload.Password); err != nil {
		return err
	}
	return nil
}

func validatePersonName(name, label string) error {
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" {
		return domain.NewAppError(400, label+" can't be blank", "error", domain.ErrValidation)
	}
	if len(trimmedName) > 30 {
		return domain.NewAppError(400, label+" is too long (maximum is 30 characters)", "error", domain.ErrValidation)
	}
	if !namePattern.MatchString(trimmedName) {
		return domain.NewAppError(400, label+" is invalid", "error", domain.ErrValidation)
	}
	return nil
}

func validateSignupEmail(email string) error {
	normalizedEmail := strings.ToLower(strings.TrimSpace(email))
	if len(normalizedEmail) < 5 {
		return domain.NewAppError(400, "Email is invalid", "error", domain.ErrValidation)
	}
	if len(normalizedEmail) > 64 {
		return domain.NewAppError(400, "Email is invalid", "error", domain.ErrValidation)
	}
	if !emailPattern.MatchString(normalizedEmail) {
		return domain.NewAppError(400, "Email is invalid", "error", domain.ErrValidation)
	}
	return nil
}

func validatePasswordStrength(password string) error {
	trimmedPassword := strings.TrimSpace(password)
	if trimmedPassword == "" {
		return domain.NewAppError(400, "Password can't be blank", "error", domain.ErrValidation)
	}
	if len(trimmedPassword) < 8 {
		return domain.NewAppError(400, "Password is too short (minimum is 8 characters)", "error", domain.ErrValidation)
	}
	if len(trimmedPassword) > 128 {
		return domain.NewAppError(400, "Password is too long (maximum is 128 characters)", "error", domain.ErrValidation)
	}

	hasLetter := false
	hasDigit := false
	for _, character := range trimmedPassword {
		if unicode.IsLetter(character) {
			hasLetter = true
		}
		if unicode.IsDigit(character) {
			hasDigit = true
		}
	}
	// Stronger than Node's current Joi (min-length only): require letter + digit.
	if !hasLetter || !hasDigit {
		return domain.NewAppError(
			400,
			"Password should have at least 1 letter and 1 number",
			"error",
			domain.ErrValidation,
		)
	}
	return nil
}
