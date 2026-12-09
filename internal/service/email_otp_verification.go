package service

import (
	"context"
	"log/slog"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
	"github.com/coindcx/dcx-auth-go/internal/platform/accesslog"
	"github.com/coindcx/dcx-auth-go/internal/platform/analytics"
	jwtpkg "github.com/coindcx/dcx-auth-go/internal/platform/jwt"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
	"github.com/coindcx/dcx-auth-go/internal/repository"
)

const purposeEmailOTPVerification = "email_otp_verification"

// EmailOTPVerificationService verifies signup email OTP and completes registration (Node email+phone finale).
type EmailOTPVerificationService struct {
	userRepository                repository.UserRepository
	leadRepository                repository.LeadRepository
	deviceRepository              repository.DeviceRepository
	registrationSessionRepository repository.RegistrationSessionRepository
	jwtKeyStore                   *jwtpkg.KeyStore
	analyticsPublisher            analytics.Publisher
	accessLogRecorder             accesslog.Recorder
	logger                        *slog.Logger
}

func NewEmailOTPVerificationService(
	userRepository repository.UserRepository,
	leadRepository repository.LeadRepository,
	deviceRepository repository.DeviceRepository,
	registrationSessionRepository repository.RegistrationSessionRepository,
	jwtKeyStore *jwtpkg.KeyStore,
	analyticsPublisher analytics.Publisher,
	accessLogRecorder accesslog.Recorder,
	logger *slog.Logger,
) *EmailOTPVerificationService {
	return &EmailOTPVerificationService{
		userRepository:                userRepository,
		leadRepository:                leadRepository,
		deviceRepository:              deviceRepository,
		registrationSessionRepository: registrationSessionRepository,
		jwtKeyStore:                   jwtKeyStore,
		analyticsPublisher:            analyticsPublisher,
		accessLogRecorder:             accessLogRecorder,
		logger:                        logger,
	}
}

// VerifyAndCompleteSignup checks OTP, creates verified user from draft, mints session JWT.
func (service *EmailOTPVerificationService) VerifyAndCompleteSignup(
	ctx context.Context,
	request dto.EmailOTPVerificationRequest,
) (*dto.EmailOTPVerificationResponse, error) {
	userPayload := request.User
	requestToken := strings.TrimSpace(userPayload.Token)

	steplog.Info(service.logger, "service", "email otp verification started",
		"request_token", requestToken,
		"purpose", userPayload.Purpose,
	)

	if userPayload.Purpose != purposeEmailOTPVerification {
		return nil, domain.NewAppError(400, "Invalid Request", "error", domain.ErrInvalidPurpose)
	}

	sessionState, err := service.registrationSessionRepository.GetRegistrationSession(ctx, requestToken)
	if err != nil {
		steplog.Error(service.logger, "service", "load registration session failed",
			"request_token", requestToken, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	if sessionState == "" {
		steplog.Warn(service.logger, "service", "registration session missing",
			"request_token", requestToken)
		return nil, domain.NewAppError(422, "Invalid Request", "error", domain.ErrValidation)
	}

	draft, err := service.registrationSessionRepository.GetSignupDraft(ctx, requestToken)
	if err != nil {
		steplog.Error(service.logger, "service", "load signup draft failed",
			"request_token", requestToken, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	if draft == nil || draft.Email == "" || draft.PasswordHash == "" {
		steplog.Warn(service.logger, "service", "signup draft missing",
			"request_token", requestToken)
		return nil, domain.NewAppError(422, "Invalid Request", "error", domain.ErrValidation)
	}

	normalizedEmail := strings.ToLower(strings.TrimSpace(draft.Email))
	if requestedEmail := strings.ToLower(strings.TrimSpace(userPayload.Email)); requestedEmail != "" && requestedEmail != normalizedEmail {
		steplog.Warn(service.logger, "service", "request email mismatch vs draft",
			"request_token", requestToken)
		return nil, domain.NewAppError(422, "Invalid Request", "error", domain.ErrValidation)
	}

	// Idempotent soft path if email already registered.
	existingUser, err := service.userRepository.FindByEmail(ctx, normalizedEmail)
	if err != nil {
		steplog.Error(service.logger, "service", "user lookup failed",
			"email", normalizedEmail, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	if existingUser != nil {
		steplog.Info(service.logger, "service", "user already exists — soft success",
			"email", normalizedEmail, "user_id", existingUser.ID)
		_ = service.registrationSessionRepository.ClearSignupKeys(ctx, requestToken, normalizedEmail)
		return softSuccessOTPResponse(), nil
	}

	if err := service.registrationSessionRepository.MatchAndConsumeEmailOTP(
		ctx,
		normalizedEmail,
		strings.TrimSpace(userPayload.EmailOTP),
	); err != nil {
		steplog.Warn(service.logger, "service", "email otp match failed",
			"email", normalizedEmail, "err", err)
		return nil, err
	}
	steplog.Info(service.logger, "service", "email otp verified",
		"email", normalizedEmail, "request_token", requestToken)

	_ = service.registrationSessionRepository.SaveRegistrationSession(
		ctx, requestToken, repository.RegistrationSessionStateEmail,
	)

	user, err := service.userRepository.CreateVerifiedFromDraft(ctx, *draft)
	if err != nil {
		steplog.Error(service.logger, "service", "create user failed",
			"email", normalizedEmail, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	steplog.Info(service.logger, "service", "user created and email verified",
		"user_id", user.ID, "email", user.Email)

	deviceDetails, _ := domain.DeviceDetailsFromContext(ctx)
	service.markLeadVerified(ctx, user, deviceDetails.Source)
	service.flushCommsAudit(ctx, requestToken, user.ID)
	service.trackSignupCompleted(ctx, user, deviceDetails)
	service.recordSignupAccessLog(ctx, user, deviceDetails)

	if err := service.registrationSessionRepository.ClearSignupKeys(ctx, requestToken, normalizedEmail); err != nil {
		steplog.Error(service.logger, "service", "clear signup keys failed",
			"request_token", requestToken, "err", err)
	}

	sessionDevice, err := service.deviceRepository.CreateVerifiedDevice(ctx, user.ID, deviceDetails)
	if err != nil {
		steplog.Error(service.logger, "service", "create device failed",
			"user_id", user.ID, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}
	steplog.Info(service.logger, "service", "device created",
		"user_id", user.ID,
		"device_id", sessionDevice.ID,
		"device_token_preview", steplog.Preview(sessionDevice.DeviceToken, 12),
	)

	isWeb := !isMobileSource(deviceDetails.Source)
	authToken, sessionID, expiresAt, err := service.jwtKeyStore.MintSessionToken(
		user.ID,
		deviceDetails.Source,
		deviceDetails.UserAgent,
		deviceDetails.IPAddress,
		deviceDetails.CountryCode,
		isWeb,
	)
	if err != nil {
		steplog.Error(service.logger, "service", "mint session jwt failed",
			"user_id", user.ID, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}

	if err := service.deviceRepository.BindSession(ctx, sessionDevice.ID, sessionID, expiresAt); err != nil {
		steplog.Error(service.logger, "service", "bind device session failed",
			"device_id", sessionDevice.ID, "session_id", sessionID, "err", err)
		return nil, domain.NewAppError(422, "Invalid Request", "error", err)
	}

	steplog.Info(service.logger, "service", "signup completed with session jwt",
		"user_id", user.ID,
		"device_id", sessionDevice.ID,
		"session_id", sessionID,
		"session_expire_at", expiresAt,
		"jwt_kid", service.jwtKeyStore.ActiveKid(),
	)

	return &dto.EmailOTPVerificationResponse{
		Code:        200,
		Status:      "success",
		Message:     "success",
		Data:        "success",
		AuthToken:   authToken,
		DeviceToken: sessionDevice.DeviceToken,
		User: &dto.SignupUserView{
			UserID:    user.ID,
			Email:     user.Email,
			FirstName: user.FirstName,
			LastName:  user.LastName,
		},
	}, nil
}

func softSuccessOTPResponse() *dto.EmailOTPVerificationResponse {
	return &dto.EmailOTPVerificationResponse{
		Code:    200,
		Status:  "success",
		Message: "success",
		Data:    "success",
	}
}

func (service *EmailOTPVerificationService) markLeadVerified(
	ctx context.Context,
	user *domain.User,
	source string,
) {
	if service.leadRepository == nil {
		return
	}
	go func() {
		bgCtx := context.WithoutCancel(ctx)
		if err := service.leadRepository.MarkLeadVerified(bgCtx, user.Email, user.ID, source); err != nil {
			steplog.Error(service.logger, "lead", "mark verified failed",
				"email", user.Email, "err", err)
			return
		}
		steplog.Info(service.logger, "lead", "lead marked verified",
			"email", user.Email, "user_id", user.ID)
	}()
}

func (service *EmailOTPVerificationService) flushCommsAudit(ctx context.Context, requestToken, userID string) {
	entry, err := service.registrationSessionRepository.TakeSignupCommsEmail(ctx, requestToken)
	if err != nil {
		steplog.Error(service.logger, "comms_audit", "flush take failed",
			"request_token", requestToken, "err", err)
		return
	}
	if entry == nil {
		steplog.Info(service.logger, "comms_audit", "nothing staged to flush",
			"request_token", requestToken)
		return
	}
	// Audit DB sink later — log intent with real user id (Node flush → Communications).
	steplog.Info(service.logger, "comms_audit", "flushed staged signup email OTP",
		"user_id", userID,
		"purpose", entry.Purpose,
		"to", entry.To,
		"sent_at", entry.SentAt,
	)
}

func (service *EmailOTPVerificationService) trackSignupCompleted(
	ctx context.Context,
	user *domain.User,
	deviceDetails domain.DeviceDetails,
) {
	if service.analyticsPublisher == nil {
		return
	}
	_ = service.analyticsPublisher.Track(ctx, user.ID, "signup_completed", map[string]any{
		"email":             user.Email,
		"flow":              "signup",
		"verification_type": "email",
		"ip":                deviceDetails.IPAddress,
		"source":            deviceDetails.Source,
	})
}

func (service *EmailOTPVerificationService) recordSignupAccessLog(
	ctx context.Context,
	user *domain.User,
	deviceDetails domain.DeviceDetails,
) {
	if service.accessLogRecorder == nil {
		return
	}
	_ = service.accessLogRecorder.Record(ctx, accesslog.Event{
		UserID:      user.ID,
		ParentID:    user.ID,
		ParentType:  "Users",
		Description: "Registration success",
		EventName:   "user::signup",
		Status:      "success",
		Device:      deviceDetails,
	})
}

func isMobileSource(source string) bool {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "app", "android", "ios", "flutter_android", "flutter_ios":
		return true
	default:
		return false
	}
}
