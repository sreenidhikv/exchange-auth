package validation

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
)

func TestDisposableEmailValidator(t *testing.T) {
	tempDir := t.TempDir()
	domainsFile := filepath.Join(tempDir, "domains.txt")
	content := "# comment\nmailinator.com\n10minutemail.com\n"
	if err := os.WriteFile(domainsFile, []byte(content), 0o644); err != nil {
		t.Fatalf("write domains file: %v", err)
	}

	validator, err := NewDisposableEmailValidator(domainsFile, []string{"blocked-extra.test"})
	if err != nil {
		t.Fatalf("new validator: %v", err)
	}

	tests := []struct {
		name        string
		email       string
		wantBlocked bool
	}{
		{name: "gmail allowed", email: "user@gmail.com", wantBlocked: false},
		{name: "mailinator blocked", email: "a@mailinator.com", wantBlocked: true},
		{name: "mixed case blocked", email: "a@Mailinator.COM", wantBlocked: true},
		{name: "extra yaml domain blocked", email: "x@blocked-extra.test", wantBlocked: true},
		{name: "coindcx allowed", email: "test101@coindcx.com", wantBlocked: false},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			err := validator.Validate(context.Background(), dto.EmailVerificationRequest{
				User: dto.EmailVerificationUser{
					FirstName: "Test",
					LastName:  "User",
					Email:     testCase.email,
					Password:  "Pass#147",
					Purpose:   "email_verification",
				},
			})
			if testCase.wantBlocked {
				if err == nil {
					t.Fatalf("expected block for %s", testCase.email)
				}
				appError, ok := err.(*domain.AppError)
				if !ok {
					t.Fatalf("expected AppError, got %T", err)
				}
				if appError.Message != disposableEmailMessage {
					t.Fatalf("message=%q", appError.Message)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestChainFailFast(t *testing.T) {
	validator, err := NewDisposableEmailValidator("", []string{"temp.test"})
	if err != nil {
		t.Fatalf("new validator: %v", err)
	}
	chain := NewChain(nil, validator)

	err = chain.Run(context.Background(), dto.EmailVerificationRequest{
		User: dto.EmailVerificationUser{Email: "a@temp.test"},
	})
	if err == nil {
		t.Fatal("expected disposable error")
	}
}
