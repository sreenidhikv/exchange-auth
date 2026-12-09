package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/config"
	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
	goredis "github.com/redis/go-redis/v9"
)

const (
	redisPurposeEmailOTP            = "signupRequestEmailOTP"
	redisPurposeRegistrationSession = "emailSignupRequestData"
	redisPurposeSignupDraft         = "emailSignupDraft"
	redisPurposeRouteRateLimit      = "api::v1::registration::email-verification"
	redisPurposeSuspiciousAlert     = "suspiciousRegistrationAlert"
	redisPurposeSignupCommsPending  = "signupCommsPending"
	RegistrationSessionStateInit    = "init"
	RegistrationSessionStateEmail   = "email"
)

// SignupCommsEntry is one staged OTP send for later Communications flush (Node SignupCommsAudit).
type SignupCommsEntry struct {
	Purpose string `json:"purpose"`
	To      string `json:"to"`
	OTP     string `json:"otp"`
	RefID   string `json:"refId,omitempty"`
	SentAt  string `json:"sentAt"`
}

// RegistrationSessionRepository stores OTP + in-flight registration token state in Redis.
type RegistrationSessionRepository interface {
	ConsumeRouteRateLimit(ctx context.Context, consumptionKey string) error
	ConsumeEmailOTPLimit(ctx context.Context, email string) error
	SaveEmailOTP(ctx context.Context, email, otp string) error
	SaveRegistrationSession(ctx context.Context, requestToken, state string) error
	SaveSignupDraft(ctx context.Context, requestToken string, draft dto.SignupDraft) error
	GetRegistrationSession(ctx context.Context, requestToken string) (string, error)
	GetSignupDraft(ctx context.Context, requestToken string) (*dto.SignupDraft, error)
	MatchAndConsumeEmailOTP(ctx context.Context, email, otp string) error
	ClearSignupKeys(ctx context.Context, requestToken, email string) error
	TryAcquireSuspiciousAlertCooldown(ctx context.Context, userID string) (bool, error)
	StageSignupCommsEmail(ctx context.Context, requestToken string, entry SignupCommsEntry) error
	// TakeSignupCommsEmail pops staged email OTP audit for flush (best-effort).
	TakeSignupCommsEmail(ctx context.Context, requestToken string) (*SignupCommsEntry, error)
}

type registrationSessionRepository struct {
	redisClient  *goredis.Client
	signupConfig config.SignupConfig
	keyPrefix    string
}

func NewRegistrationSessionRepository(
	redisClient *goredis.Client,
	redisConfig config.RedisConfig,
	signupConfig config.SignupConfig,
) RegistrationSessionRepository {
	return &registrationSessionRepository{
		redisClient:  redisClient,
		signupConfig: signupConfig,
		keyPrefix:    redisConfig.KeyPrefix,
	}
}

func (repo *registrationSessionRepository) buildKey(purpose, entity string) string {
	return fmt.Sprintf("%s::%s::%s", repo.keyPrefix, purpose, entity)
}

func (repo *registrationSessionRepository) ConsumeRouteRateLimit(ctx context.Context, consumptionKey string) error {
	rateLimitKey := repo.buildKey(redisPurposeRouteRateLimit, consumptionKey)
	return consumeFixedWindow(
		ctx,
		repo.redisClient,
		rateLimitKey,
		repo.signupConfig.RouteRateLimitMaxAttempts,
		repo.signupConfig.RouteRateLimitWindowSec,
	)
}

func (repo *registrationSessionRepository) ConsumeEmailOTPLimit(ctx context.Context, email string) error {
	rateLimitKey := repo.buildKey(redisPurposeEmailOTP+"::counter", email)
	return consumeFixedWindow(
		ctx,
		repo.redisClient,
		rateLimitKey,
		repo.signupConfig.EmailOTPMaxAttempts,
		repo.signupConfig.EmailOTPWindowSec,
	)
}

func (repo *registrationSessionRepository) SaveEmailOTP(ctx context.Context, email, otp string) error {
	otpKey := repo.buildKey(redisPurposeEmailOTP, email)
	ttl := time.Duration(repo.signupConfig.OTPTTLSec) * time.Second
	if err := repo.redisClient.Set(ctx, otpKey, otp, ttl).Err(); err != nil {
		return fmt.Errorf("save email otp: %w", err)
	}
	return nil
}

func (repo *registrationSessionRepository) SaveRegistrationSession(ctx context.Context, requestToken, state string) error {
	sessionKey := repo.buildKey(redisPurposeRegistrationSession, requestToken)
	ttl := time.Duration(repo.signupConfig.RequestTTLSec) * time.Second
	if err := repo.redisClient.Set(ctx, sessionKey, state, ttl).Err(); err != nil {
		return fmt.Errorf("save registration session: %w", err)
	}
	return nil
}

func (repo *registrationSessionRepository) SaveSignupDraft(ctx context.Context, requestToken string, draft dto.SignupDraft) error {
	payload, err := json.Marshal(draft)
	if err != nil {
		return fmt.Errorf("marshal signup draft: %w", err)
	}
	draftKey := repo.buildKey(redisPurposeSignupDraft, requestToken)
	ttl := time.Duration(repo.signupConfig.RequestTTLSec) * time.Second
	if err := repo.redisClient.Set(ctx, draftKey, payload, ttl).Err(); err != nil {
		return fmt.Errorf("save signup draft: %w", err)
	}
	return nil
}

func (repo *registrationSessionRepository) GetRegistrationSession(ctx context.Context, requestToken string) (string, error) {
	sessionKey := repo.buildKey(redisPurposeRegistrationSession, requestToken)
	state, err := repo.redisClient.Get(ctx, sessionKey).Result()
	if errors.Is(err, goredis.Nil) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get registration session: %w", err)
	}
	return state, nil
}

func (repo *registrationSessionRepository) GetSignupDraft(ctx context.Context, requestToken string) (*dto.SignupDraft, error) {
	draftKey := repo.buildKey(redisPurposeSignupDraft, requestToken)
	payload, err := repo.redisClient.Get(ctx, draftKey).Bytes()
	if errors.Is(err, goredis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get signup draft: %w", err)
	}
	var draft dto.SignupDraft
	if err := json.Unmarshal(payload, &draft); err != nil {
		return nil, fmt.Errorf("unmarshal signup draft: %w", err)
	}
	return &draft, nil
}

func (repo *registrationSessionRepository) MatchAndConsumeEmailOTP(ctx context.Context, email, otp string) error {
	otpKey := repo.buildKey(redisPurposeEmailOTP, email)
	storedOTP, err := repo.redisClient.Get(ctx, otpKey).Result()
	if errors.Is(err, goredis.Nil) {
		return domain.NewAppError(422, "Invalid Email OTP", "error", domain.ErrValidation)
	}
	if err != nil {
		return fmt.Errorf("get email otp: %w", err)
	}
	if storedOTP != otp {
		return domain.NewAppError(422, "Invalid Email OTP", "error", domain.ErrValidation)
	}
	if err := repo.redisClient.Del(ctx, otpKey).Err(); err != nil {
		return fmt.Errorf("consume email otp: %w", err)
	}
	return nil
}

func (repo *registrationSessionRepository) ClearSignupKeys(ctx context.Context, requestToken, email string) error {
	keys := []string{
		repo.buildKey(redisPurposeRegistrationSession, requestToken),
		repo.buildKey(redisPurposeSignupDraft, requestToken),
		repo.buildKey(redisPurposeSignupCommsPending, requestToken),
	}
	if email != "" {
		keys = append(keys, repo.buildKey(redisPurposeEmailOTP, email))
	}
	if err := repo.redisClient.Del(ctx, keys...).Err(); err != nil {
		return fmt.Errorf("clear signup keys: %w", err)
	}
	return nil
}

func (repo *registrationSessionRepository) TryAcquireSuspiciousAlertCooldown(
	ctx context.Context,
	userID string,
) (bool, error) {
	cooldownSec := repo.signupConfig.SuspiciousAlertCooldownSec
	if cooldownSec <= 0 {
		cooldownSec = 300
	}
	alertKey := repo.buildKey(redisPurposeSuspiciousAlert, userID)
	ok, err := repo.redisClient.SetNX(
		ctx,
		alertKey,
		"1",
		time.Duration(cooldownSec)*time.Second,
	).Result()
	if err != nil {
		return false, fmt.Errorf("suspicious alert cooldown: %w", err)
	}
	return ok, nil
}

func (repo *registrationSessionRepository) StageSignupCommsEmail(
	ctx context.Context,
	requestToken string,
	entry SignupCommsEntry,
) error {
	if requestToken == "" || entry.OTP == "" {
		return nil
	}
	if entry.SentAt == "" {
		entry.SentAt = time.Now().UTC().Format(time.RFC3339)
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal signup comms: %w", err)
	}
	hashKey := repo.buildKey(redisPurposeSignupCommsPending, requestToken)
	ttl := time.Duration(repo.signupConfig.RequestTTLSec) * time.Second
	if err := repo.redisClient.HSet(ctx, hashKey, "email", payload).Err(); err != nil {
		return fmt.Errorf("stage signup comms: %w", err)
	}
	if err := repo.redisClient.Expire(ctx, hashKey, ttl).Err(); err != nil {
		return fmt.Errorf("stage signup comms expire: %w", err)
	}
	return nil
}

func (repo *registrationSessionRepository) TakeSignupCommsEmail(
	ctx context.Context,
	requestToken string,
) (*SignupCommsEntry, error) {
	hashKey := repo.buildKey(redisPurposeSignupCommsPending, requestToken)
	raw, err := repo.redisClient.HGet(ctx, hashKey, "email").Result()
	if errors.Is(err, goredis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("take signup comms: %w", err)
	}
	_ = repo.redisClient.Del(ctx, hashKey).Err()

	var entry SignupCommsEntry
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		return nil, fmt.Errorf("unmarshal signup comms: %w", err)
	}
	return &entry, nil
}
