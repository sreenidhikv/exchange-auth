package service

import (
	"context"
	"log/slog"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/config"
	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
	"github.com/coindcx/dcx-auth-go/internal/platform/accesslog"
	"github.com/coindcx/dcx-auth-go/internal/platform/analytics"
	"github.com/coindcx/dcx-auth-go/internal/platform/email"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
	"github.com/coindcx/dcx-auth-go/internal/repository"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const purposeEmailVerification = "email_verification"

// EmailVerificationService owns the first registration step: request email OTP.
type EmailVerificationService struct {
	userRepository                repository.UserRepository
	leadRepository                repository.LeadRepository
	registrationSessionRepository repository.RegistrationSessionRepository
	emailSender                   email.Sender
	analyticsPublisher            analytics.Publisher
	accessLogRecorder             accesslog.Recorder
	signupConfig                  config.SignupConfig
	logger                        *slog.Logger
}

func NewEmailVerificationService(
	userRepository repository.UserRepository,
	leadRepository repository.LeadRepository,
	registrationSessionRepository repository.RegistrationSessionRepository,
	emailSender email.Sender,
	analyticsPublisher analytics.Publisher,
	accessLogRecorder accesslog.Recorder,
	signupConfig config.SignupConfig,
	logger *slog.Logger,
) *EmailVerificationService {
	return &EmailVerificationService{
		userRepository:                userRepository,
		leadRepository:                leadRepository,
		registrationSessionRepository: registrationSessionRepository,
		emailSender:                   emailSender,
		analyticsPublisher:            analyticsPublisher,
		accessLogRecorder:             accessLogRecorder,
		signupConfig:                  signupConfig,
		logger:                        logger,
	}
}

// RequestEmailOTP handles purpose=email_verification.
func (service *EmailVerificationService) RequestEmailOTP(
	ctx context.Context,
	request dto.EmailVerificationRequest,
) (*dto.EmailVerificationResponse, error) {
	userPayload := request.User
	normalizedEmail := strings.ToLower(strings.TrimSpace(userPayload.Email))

	steplog.Info(service.logger, "service", "email verification started",
		"email", normalizedEmail,
		"purpose", userPayload.Purpose,
		"country_short_name", userPayload.CountryShortName,
	)

	if userPayload.Purpose != purposeEmailVerification {
		steplog.Warn(service.logger, "service", "invalid purpose",
			"purpose", userPayload.Purpose)
		return nil, domain.NewAppError(400, "Invalid Request", "error", domain.ErrInvalidPurpose)
	}

	steplog.Info(service.logger, "service", "looking up existing user by email",
		"email", normalizedEmail)
	existingUser, err := service.userRepository.FindByEmail(ctx, normalizedEmail)
	if err != nil {
		steplog.Error(service.logger, "service", "user lookup failed",
			"email", normalizedEmail, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}

	if existingUser != nil {
		steplog.Info(service.logger, "service", "existing user found — soft-success path",
			"email", normalizedEmail,
			"user_id", existingUser.ID,
			"account_verified", existingUser.AccountVerified,
		)
		service.handleExistingUserSoftPath(ctx, existingUser)
		response := &dto.EmailVerificationResponse{
			Code:    200,
			Status:  "success",
			Message: "success",
			Data:    "success",
		}
		steplog.Info(service.logger, "service", "soft-success response (no token, anti-enum)",
			"email", normalizedEmail,
			"code", response.Code,
		)
		return response, nil
	}

	steplog.Info(service.logger, "service", "new email — consuming OTP rate limit",
		"email", normalizedEmail)
	if err := service.registrationSessionRepository.ConsumeEmailOTPLimit(ctx, normalizedEmail); err != nil {
		steplog.Warn(service.logger, "service", "email OTP rate limited",
			"email", normalizedEmail, "err", err)
		return nil, err
	}

	otpCode, err := generateNumericOTP(service.signupConfig.OTPLength)
	if err != nil {
		steplog.Error(service.logger, "service", "otp generation failed", "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	steplog.Info(service.logger, "service", "otp generated",
		"email", normalizedEmail,
		"otp_len", len(otpCode),
	)

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(userPayload.Password), bcrypt.DefaultCost)
	if err != nil {
		steplog.Error(service.logger, "service", "password hash failed", "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	steplog.Info(service.logger, "service", "password hashed for signup draft")

	requestToken := uuid.NewString()
	deviceDetails, _ := domain.DeviceDetailsFromContext(ctx)

	if err := service.registrationSessionRepository.SaveEmailOTP(ctx, normalizedEmail, otpCode); err != nil {
		steplog.Error(service.logger, "service", "save otp to redis failed",
			"email", normalizedEmail, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	steplog.Info(service.logger, "service", "otp saved to redis",
		"email", normalizedEmail)

	if err := service.registrationSessionRepository.SaveRegistrationSession(
		ctx,
		requestToken,
		repository.RegistrationSessionStateInit,
	); err != nil {
		steplog.Error(service.logger, "service", "save registration session failed",
			"request_token", requestToken, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	steplog.Info(service.logger, "service", "registration session saved",
		"request_token", requestToken,
		"state", repository.RegistrationSessionStateInit,
	)

	draft := dto.SignupDraft{
		FirstName:    strings.TrimSpace(userPayload.FirstName),
		LastName:     strings.TrimSpace(userPayload.LastName),
		Email:        normalizedEmail,
		PasswordHash: string(passwordHash),
	}
	if err := service.registrationSessionRepository.SaveSignupDraft(ctx, requestToken, draft); err != nil {
		steplog.Error(service.logger, "service", "save signup draft failed",
			"request_token", requestToken, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	steplog.Info(service.logger, "service", "signup draft saved",
		"request_token", requestToken,
		"email", normalizedEmail,
	)

	service.scheduleLeadUpsert(ctx, userPayload, normalizedEmail, requestToken, deviceDetails)

	steplog.Info(service.logger, "service", "sending email OTP",
		"email", normalizedEmail, "first_name", userPayload.FirstName)
	if err := service.emailSender.SendEmailVerificationOTP(
		ctx,
		normalizedEmail,
		userPayload.FirstName,
		otpCode,
	); err != nil {
		steplog.Error(service.logger, "service", "send email otp failed",
			"email", normalizedEmail, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	steplog.Info(service.logger, "service", "email OTP dispatched",
		"email", normalizedEmail)

	service.stageCommsAudit(ctx, requestToken, normalizedEmail, otpCode)
	service.trackOTPRequested(ctx, requestToken, normalizedEmail, deviceDetails)
	service.recordOTPAccessLog(ctx, requestToken, deviceDetails)

	response := &dto.EmailVerificationResponse{
		Code:    200,
		Status:  "success",
		Message: "success",
		Data:    "success",
		Token:   requestToken,
	}
	steplog.Info(service.logger, "service", "email verification completed",
		"email", normalizedEmail,
		"request_token", requestToken,
		"ip", deviceDetails.IPAddress,
		"country", deviceDetails.CountryCode,
		"code", response.Code,
		"has_token", true,
	)
	return response, nil
}

func (service *EmailVerificationService) scheduleLeadUpsert(
	ctx context.Context,
	userPayload dto.EmailVerificationUser,
	normalizedEmail, requestToken string,
	deviceDetails domain.DeviceDetails,
) {
	if service.leadRepository == nil {
		steplog.Info(service.logger, "lead", "lead repository not configured — skip")
		return
	}
	country := strings.ToUpper(strings.TrimSpace(userPayload.CountryShortName))
	if country == "" {
		country = strings.ToUpper(strings.TrimSpace(userPayload.PhoneCountryShortName))
	}
	if country == "" {
		country = deviceDetails.CountryCode
	}
	if country == "" {
		country = "IN"
	}

	lead := &domain.Lead{
		UserID:    requestToken,
		FirstName: strings.TrimSpace(userPayload.FirstName),
		LastName:  strings.TrimSpace(userPayload.LastName),
		Email:     normalizedEmail,
		Country:   country,
		Source:    deviceDetails.Source,
		Status:    domain.LeadStatusInit,
	}

	steplog.Info(service.logger, "lead", "scheduling lead upsert",
		"email", normalizedEmail,
		"country", country,
		"status", lead.Status,
		"request_token", requestToken,
	)

	go func() {
		bgCtx := context.WithoutCancel(ctx)
		if err := service.leadRepository.UpsertSignupLead(bgCtx, lead); err != nil {
			steplog.Error(service.logger, "lead", "signup lead upsert failed",
				"email", normalizedEmail, "err", err)
			return
		}
		steplog.Info(service.logger, "lead", "signup lead upserted",
			"email", normalizedEmail, "status", lead.Status)
	}()
}

func (service *EmailVerificationService) stageCommsAudit(
	ctx context.Context,
	requestToken, email, otpCode string,
) {
	steplog.Info(service.logger, "comms_audit", "staging signup email OTP in redis",
		"request_token", requestToken,
		"to", email,
		"otp_len", len(otpCode),
	)
	if err := service.registrationSessionRepository.StageSignupCommsEmail(ctx, requestToken, repository.SignupCommsEntry{
		Purpose: "signupRequestEmailOTP",
		To:      email,
		OTP:     otpCode,
	}); err != nil {
		steplog.Error(service.logger, "comms_audit", "stage failed",
			"request_token", requestToken, "err", err)
		return
	}
	steplog.Info(service.logger, "comms_audit", "staged OK (flush on user create later)",
		"request_token", requestToken)
}

func (service *EmailVerificationService) trackOTPRequested(
	ctx context.Context,
	requestToken, email string,
	deviceDetails domain.DeviceDetails,
) {
	if service.analyticsPublisher == nil {
		return
	}
	steplog.Info(service.logger, "analytics", "tracking otp_requested",
		"request_token", requestToken, "email", email)
	_ = service.analyticsPublisher.Track(ctx, requestToken, "otp_requested", map[string]any{
		"email":             email,
		"flow":              "signup",
		"verification_type": "email",
		"ip":                deviceDetails.IPAddress,
		"source":            deviceDetails.Source,
	})
}

func (service *EmailVerificationService) recordOTPAccessLog(
	ctx context.Context,
	requestToken string,
	deviceDetails domain.DeviceDetails,
) {
	if service.accessLogRecorder == nil {
		return
	}
	steplog.Info(service.logger, "access_log", "recording Email OTP Sent",
		"request_token", requestToken,
		"event", "user::registration_otp_sent",
	)
	_ = service.accessLogRecorder.Record(ctx, accesslog.Event{
		UserID:      requestToken,
		ParentID:    requestToken,
		ParentType:  "Registration",
		Description: "Email OTP Sent",
		EventName:   "user::registration_otp_sent",
		Status:      "success",
		Device:      deviceDetails,
	})
}

func (service *EmailVerificationService) handleExistingUserSoftPath(
	ctx context.Context,
	existingUser *domain.User,
) {
	if existingUser.AccountVerified {
		steplog.Info(service.logger, "suspicious_alert", "verified existing user — maybe alert",
			"user_id", existingUser.ID)
		service.maybeSendSuspiciousRegistrationAlert(ctx, existingUser)
	} else {
		steplog.Info(service.logger, "suspicious_alert", "existing user not verified — skip alert",
			"user_id", existingUser.ID)
	}
}

func (service *EmailVerificationService) maybeSendSuspiciousRegistrationAlert(
	ctx context.Context,
	existingUser *domain.User,
) {
	allowed, err := service.registrationSessionRepository.TryAcquireSuspiciousAlertCooldown(ctx, existingUser.ID)
	if err != nil {
		steplog.Error(service.logger, "suspicious_alert", "cooldown check failed",
			"user_id", existingUser.ID, "err", err)
		return
	}
	if !allowed {
		steplog.Info(service.logger, "suspicious_alert", "skipped — still in cooldown",
			"user_id", existingUser.ID)
		return
	}

	steplog.Info(service.logger, "suspicious_alert", "sending alert email",
		"user_id", existingUser.ID, "email", existingUser.Email)
	if err := service.emailSender.SendSuspiciousRegistrationAlert(
		ctx,
		existingUser.Email,
		existingUser.FirstName,
		existingUser.ID,
	); err != nil {
		steplog.Error(service.logger, "suspicious_alert", "email send failed",
			"user_id", existingUser.ID, "err", err)
		return
	}
	steplog.Info(service.logger, "suspicious_alert", "email sent",
		"user_id", existingUser.ID)
}
