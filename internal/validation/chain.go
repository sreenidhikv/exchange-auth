package validation

import (
	"context"
	"errors"
	"log/slog"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
)

// RequestValidator is one step in the registration validation pipeline.
type RequestValidator interface {
	Name() string
	Validate(ctx context.Context, request dto.EmailVerificationRequest) error
}

// Chain runs validators in order and stops on the first error (fail-fast).
type Chain struct {
	validators []RequestValidator
	logger     *slog.Logger
}

func NewChain(logger *slog.Logger, validators ...RequestValidator) *Chain {
	return &Chain{validators: validators, logger: logger}
}

func (chain *Chain) Run(ctx context.Context, request dto.EmailVerificationRequest) error {
	if chain.logger != nil {
		names := make([]string, 0, len(chain.validators))
		for _, requestValidator := range chain.validators {
			names = append(names, requestValidator.Name())
		}
		steplog.Info(chain.logger, "validation_chain", "starting domain validators",
			"validators", names,
			"email", request.User.Email,
			"purpose", request.User.Purpose,
			"country_short_name", request.User.CountryShortName,
		)
	}

	for _, requestValidator := range chain.validators {
		name := requestValidator.Name()
		if chain.logger != nil {
			steplog.Info(chain.logger, "validation_chain", "running validator",
				"validator", name,
			)
		}
		if err := requestValidator.Validate(ctx, request); err != nil {
			if chain.logger != nil {
				message := err.Error()
				var appError *domain.AppError
				if errors.As(err, &appError) {
					message = appError.Message
				}
				steplog.Warn(chain.logger, "validation_chain", "validator failed (fail-fast)",
					"validator", name,
					"message", message,
					"err", err,
				)
			}
			return err
		}
		if chain.logger != nil {
			steplog.Info(chain.logger, "validation_chain", "validator passed",
				"validator", name,
			)
		}
	}

	if chain.logger != nil {
		steplog.Info(chain.logger, "validation_chain", "all validators passed")
	}
	return nil
}
