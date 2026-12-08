package validation

import (
	"context"
	"testing"

	"github.com/coindcx/dcx-auth-go/internal/config"
	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
)

func TestCountrySignupValidator(t *testing.T) {
	validator := NewCountrySignupValidator(config.SignupConfig{
		CountryCodes: map[string]string{
			"IN": "+91",
			"US": "+1",
			"CU": "+53",
		},
		RestrictedCountryCodes:  []string{"KP"},
		BlockSignupCountryCodes: []string{"CU"},
	})

	t.Run("allows IN", func(t *testing.T) {
		err := validator.Validate(context.Background(), dto.EmailVerificationRequest{
			User: dto.EmailVerificationUser{CountryShortName: "IN"},
		})
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("blocks CU via block_signup", func(t *testing.T) {
		err := validator.Validate(context.Background(), dto.EmailVerificationRequest{
			User: dto.EmailVerificationUser{CountryShortName: "CU"},
		})
		if err == nil {
			t.Fatal("expected block")
		}
	})

	t.Run("blocks KP via restricted", func(t *testing.T) {
		err := validator.Validate(context.Background(), dto.EmailVerificationRequest{
			User: dto.EmailVerificationUser{CountryShortName: "KP"},
		})
		if err == nil {
			t.Fatal("expected block")
		}
	})

	t.Run("invalid country not in map", func(t *testing.T) {
		err := validator.Validate(context.Background(), dto.EmailVerificationRequest{
			User: dto.EmailVerificationUser{CountryShortName: "ZZ"},
		})
		if err == nil {
			t.Fatal("expected invalid country")
		}
	})

	t.Run("blocks IP geo country", func(t *testing.T) {
		ctx := domain.WithDeviceDetails(context.Background(), domain.DeviceDetails{
			IPAddress:   "1.2.3.4",
			CountryCode: "CU",
		})
		err := validator.Validate(ctx, dto.EmailVerificationRequest{
			User: dto.EmailVerificationUser{},
		})
		if err == nil {
			t.Fatal("expected IP country block")
		}
	})
}
