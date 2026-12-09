package controller

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/coindcx/dcx-auth-go/internal/dto"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
	"github.com/coindcx/dcx-auth-go/internal/service"
	"github.com/coindcx/dcx-auth-go/internal/validation"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/go-playground/validator/v10"
)

// EmailVerificationController handles HTTP for the email OTP request step.
type EmailVerificationController struct {
	emailVerificationService *service.EmailVerificationService
	validationChain          *validation.Chain
	structValidator          *validator.Validate
	logger                   *slog.Logger
}

func NewEmailVerificationController(
	emailVerificationService *service.EmailVerificationService,
	validationChain *validation.Chain,
	logger *slog.Logger,
) *EmailVerificationController {
	return &EmailVerificationController{
		emailVerificationService: emailVerificationService,
		validationChain:          validationChain,
		structValidator:          validator.New(),
		logger:                   logger,
	}
}

// RequestEmailOTP POST /api/v1/registration/email-verification
func (controller *EmailVerificationController) RequestEmailOTP(
	responseWriter http.ResponseWriter,
	httpRequest *http.Request,
) {
	requestID := chimiddleware.GetReqID(httpRequest.Context())
	steplog.Info(controller.logger, "controller", "email-verification request received",
		"request_id", requestID,
		"path", httpRequest.URL.Path,
	)

	var request dto.EmailVerificationRequest
	if err := json.NewDecoder(httpRequest.Body).Decode(&request); err != nil {
		steplog.Warn(controller.logger, "controller", "json decode failed after decrypt",
			"request_id", requestID, "err", err)
		writeJSON(responseWriter, http.StatusBadRequest, dto.ErrorResponse{
			Code:    400,
			Status:  "error",
			Message: "Bad Request",
		})
		return
	}

	steplog.Info(controller.logger, "controller", "request body decoded (plaintext after RSA)",
		"request_id", requestID,
		"email", request.User.Email,
		"first_name", request.User.FirstName,
		"last_name", request.User.LastName,
		"purpose", request.User.Purpose,
		"country_short_name", request.User.CountryShortName,
		"password", steplog.RedactSecret(request.User.Password),
	)

	if err := controller.structValidator.Struct(request); err != nil {
		steplog.Warn(controller.logger, "controller", "DTO/struct validation failed",
			"request_id", requestID, "err", err)
		writeJSON(responseWriter, http.StatusBadRequest, dto.ErrorResponse{
			Code:    400,
			Status:  "error",
			Message: "Invalid Request",
		})
		return
	}
	steplog.Info(controller.logger, "controller", "DTO/struct validation passed",
		"request_id", requestID)

	if controller.validationChain != nil {
		if err := controller.validationChain.Run(httpRequest.Context(), request); err != nil {
			writeAppError(responseWriter, controller.logger, requestID, err)
			return
		}
	}

	steplog.Info(controller.logger, "controller", "calling email verification service",
		"request_id", requestID, "email", request.User.Email)

	response, err := controller.emailVerificationService.RequestEmailOTP(httpRequest.Context(), request)
	if err != nil {
		writeAppError(responseWriter, controller.logger, requestID, err)
		return
	}

	steplog.Info(controller.logger, "controller", "email-verification response",
		"request_id", requestID,
		"code", response.Code,
		"status", response.Status,
		"message", response.Message,
		"has_token", response.Token != "",
		"token_preview", steplog.Preview(response.Token, 12),
	)
	writeJSON(responseWriter, http.StatusOK, response)
}
