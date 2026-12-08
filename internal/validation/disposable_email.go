package validation

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
)

const disposableEmailMessage = "Disposable email detected, please use a valid email"

// DisposableEmailValidator blocks known throwaway email domains (not format/MX checks).
type DisposableEmailValidator struct {
	blockedDomains map[string]struct{}
}

func NewDisposableEmailValidator(domainsFilePath string, extraDomains []string) (*DisposableEmailValidator, error) {
	blockedDomains := make(map[string]struct{}, 1024)

	if domainsFilePath != "" {
		if err := loadDomainsFile(domainsFilePath, blockedDomains); err != nil {
			return nil, err
		}
	}

	for _, domainName := range extraDomains {
		normalizedDomain := normalizeDomain(domainName)
		if normalizedDomain == "" {
			continue
		}
		blockedDomains[normalizedDomain] = struct{}{}
	}

	return &DisposableEmailValidator{blockedDomains: blockedDomains}, nil
}

func (validator *DisposableEmailValidator) Name() string {
	return "disposable_email"
}

func (validator *DisposableEmailValidator) Validate(
	_ context.Context,
	request dto.EmailVerificationRequest,
) error {
	domainName, ok := extractEmailDomain(request.User.Email)
	if !ok {
		// DTO email tag should already catch this; keep a safe guard.
		return domain.NewAppError(400, "Invalid Request", "error", domain.ErrValidation)
	}

	if _, blocked := validator.blockedDomains[domainName]; blocked {
		return domain.NewAppError(400, disposableEmailMessage, "error", nil)
	}
	return nil
}

func (validator *DisposableEmailValidator) Size() int {
	return len(validator.blockedDomains)
}

func loadDomainsFile(filePath string, blockedDomains map[string]struct{}) error {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open disposable domains file %s: %w", filePath, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	// Some domain lines are short; default buffer is enough for this list.
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		normalizedDomain := normalizeDomain(line)
		if normalizedDomain == "" {
			continue
		}
		blockedDomains[normalizedDomain] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read disposable domains file: %w", err)
	}
	return nil
}

func extractEmailDomain(email string) (string, bool) {
	trimmedEmail := strings.TrimSpace(email)
	atIndex := strings.LastIndex(trimmedEmail, "@")
	if atIndex < 0 || atIndex == len(trimmedEmail)-1 {
		return "", false
	}
	return normalizeDomain(trimmedEmail[atIndex+1:]), true
}

func normalizeDomain(domainName string) string {
	return strings.ToLower(strings.TrimSpace(domainName))
}
