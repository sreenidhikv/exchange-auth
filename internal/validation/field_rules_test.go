package validation

import (
	"context"
	"testing"

	"github.com/coindcx/dcx-auth-go/internal/dto"
)

func TestFieldRulesValidator(t *testing.T) {
	validator := NewFieldRulesValidator()

	t.Run("accepts strong password", func(t *testing.T) {
		err := validator.Validate(context.Background(), dto.EmailVerificationRequest{
			User: dto.EmailVerificationUser{
				FirstName: "Test",
				LastName:  "User",
				Email:     "ok@coindcx.com",
				Password:  "Pass#147",
				Purpose:   "email_verification",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("rejects weak password", func(t *testing.T) {
		err := validator.Validate(context.Background(), dto.EmailVerificationRequest{
			User: dto.EmailVerificationUser{
				FirstName: "Test",
				LastName:  "User",
				Email:     "ok@coindcx.com",
				Password:  "password",
				Purpose:   "email_verification",
			},
		})
		if err == nil {
			t.Fatal("expected password strength error")
		}
	})

	t.Run("rejects bad name", func(t *testing.T) {
		err := validator.Validate(context.Background(), dto.EmailVerificationRequest{
			User: dto.EmailVerificationUser{
				FirstName: "Test!",
				LastName:  "User",
				Email:     "ok@coindcx.com",
				Password:  "Pass#147",
				Purpose:   "email_verification",
			},
		})
		if err == nil {
			t.Fatal("expected name error")
		}
	})
}
