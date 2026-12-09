package controller

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/coindcx/dcx-auth-go/internal/dto"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
	"github.com/coindcx/dcx-auth-go/internal/service"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/go-playground/validator/v10"
)

// EmailOTPVerificationController handles signup completion (OTP verify + JWT).
type EmailOTPVerificationController struct {
	emailOTPVerificationService *service.EmailOTPVerificationService
	structValidator             *validator.Validate
	logger                      *slog.Logger
}

func NewEmailOTPVerificationController(
	emailOTPVerificationService *service.EmailOTPVerificationService,
	logger *slog.Logger,
) *EmailOTPVerificationController {
	return &EmailOTPVerificationController{
		emailOTPVerificationService: emailOTPVerificationService,
		structValidator:             validator.New(),
		logger:                      logger,
	}
}

// VerifyAndComplete POST /api/v1/registration/email-otp-verification
func (controller *EmailOTPVerificationController) VerifyAndComplete(
	responseWriter http.ResponseWriter,
	httpRequest *http.Request,
) {
	requestID := chimiddleware.GetReqID(httpRequest.Context())
	steplog.Info(controller.logger, "controller", "email-otp-verification request received",
		"request_id", requestID,
		"path", httpRequest.URL.Path,
	)

	var request dto.EmailOTPVerificationRequest
	if err := json.NewDecoder(httpRequest.Body).Decode(&request); err != nil {
		steplog.Warn(controller.logger, "controller", "json decode failed",
			"request_id", requestID, "err", err)
		writeJSON(responseWriter, http.StatusBadRequest, dto.ErrorResponse{
			Code:    400,
			Status:  "error",
			Message: "Bad Request",
		})
		return
	}

	steplog.Info(controller.logger, "controller", "otp verification body decoded",
		"request_id", requestID,
		"token", steplog.Preview(request.User.Token, 12),
		"purpose", request.User.Purpose,
		"email_otp", steplog.RedactSecret(request.User.EmailOTP),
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

	response, err := controller.emailOTPVerificationService.VerifyAndCompleteSignup(
		httpRequest.Context(),
		request,
	)
	if err != nil {
		writeAppError(responseWriter, controller.logger, requestID, err)
		return
	}

	if response.AuthToken != "" {
		responseWriter.Header().Set("X-Authentication", response.AuthToken)
	}
	if response.DeviceToken != "" {
		responseWriter.Header().Set("X-Device-Token", response.DeviceToken)
	}

	steplog.Info(controller.logger, "controller", "email-otp-verification response",
		"request_id", requestID,
		"code", response.Code,
		"has_auth_token", response.AuthToken != "",
		"user_id", userIDFromResponse(response),
	)
	writeJSON(responseWriter, http.StatusOK, response)
}

func userIDFromResponse(response *dto.EmailOTPVerificationResponse) string {
	if response == nil || response.User == nil {
		return ""
	}
	return response.User.UserID
}
