package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/config"
	"github.com/coindcx/dcx-auth-go/internal/controller"
	"github.com/coindcx/dcx-auth-go/internal/dao"
	"github.com/coindcx/dcx-auth-go/internal/middleware"
	"github.com/coindcx/dcx-auth-go/internal/platform/accesslog"
	"github.com/coindcx/dcx-auth-go/internal/platform/analytics"
	"github.com/coindcx/dcx-auth-go/internal/platform/email"
	"github.com/coindcx/dcx-auth-go/internal/platform/geoip"
	jwtpkg "github.com/coindcx/dcx-auth-go/internal/platform/jwt"
	"github.com/coindcx/dcx-auth-go/internal/platform/logger"
	"github.com/coindcx/dcx-auth-go/internal/platform/postgres"
	redisplatform "github.com/coindcx/dcx-auth-go/internal/platform/redis"
	rsaplatform "github.com/coindcx/dcx-auth-go/internal/platform/rsa"
	"github.com/coindcx/dcx-auth-go/internal/platform/signature"
	"github.com/coindcx/dcx-auth-go/internal/repository"
	"github.com/coindcx/dcx-auth-go/internal/service"
	"github.com/coindcx/dcx-auth-go/internal/validation"
	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

func main() {
	appConfig, err := config.Load(os.Getenv("CONFIG_PATH"))
	if err != nil {
		panic(err)
	}

	appLogger := logger.New(appConfig.Logging.Level)
	appLogger.Info("starting dcx-auth-go", "addr", appConfig.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dbPool, err := postgres.NewPool(ctx, appConfig.Postgres)
	if err != nil {
		appLogger.Error("postgres init failed", "err", err)
		os.Exit(1)
	}
	defer dbPool.Close()

	redisClient, err := redisplatform.NewClient(ctx, appConfig.Redis)
	if err != nil {
		appLogger.Error("redis init failed", "err", err)
		os.Exit(1)
	}
	defer func() { _ = redisClient.Close() }()

	signatureKeyStore, err := signature.LoadKeyStore(
		appConfig.Security.SignatureSecrets,
		appConfig.Security.ActiveSignatureKid,
	)
	if err != nil {
		appLogger.Error("signature keystore init failed", "err", err)
		os.Exit(1)
	}
	appLogger.Info("signature keystore loaded",
		"active_signature_kid", signatureKeyStore.ActiveSignatureKid(),
		"secrets", len(appConfig.Security.SignatureSecrets),
	)

	rsaKeyStore, err := rsaplatform.LoadKeyStore(
		appConfig.Security.RSAKeys,
		appConfig.Security.ActiveEncryptKid,
	)
	if err != nil {
		appLogger.Error("rsa keystore init failed", "err", err)
		os.Exit(1)
	}
	appLogger.Info("rsa keystore loaded",
		"active_encrypt_kid", rsaKeyStore.ActiveEncryptKid(),
		"keys", len(appConfig.Security.RSAKeys),
	)

	jwtKeyStore, err := jwtpkg.LoadKeyStore(
		appConfig.Security.JWTSecrets,
		appConfig.Security.ActiveJWTKid,
		appConfig.Security.JWTExpiryWeb,
		appConfig.Security.JWTExpiryApp,
	)
	if err != nil {
		appLogger.Error("jwt keystore init failed", "err", err)
		os.Exit(1)
	}
	appLogger.Info("jwt keystore loaded",
		"active_jwt_kid", jwtKeyStore.ActiveKid(),
		"secrets", len(appConfig.Security.JWTSecrets),
	)

	userDAO := dao.NewUserDAO(dbPool)
	userRepository := repository.NewUserRepository(userDAO)
	leadDAO := dao.NewLeadDAO(dbPool)
	leadRepository := repository.NewLeadRepository(leadDAO)
	deviceDAO := dao.NewDeviceDAO(dbPool)
	deviceRepository := repository.NewDeviceRepository(deviceDAO)
	registrationSessionRepository := repository.NewRegistrationSessionRepository(
		redisClient,
		appConfig.Redis,
		appConfig.Signup,
	)
	emailSender := email.NewLogSender(appLogger)
	analyticsPublisher := analytics.NewLogPublisher(appLogger)
	accessLogRecorder := accesslog.NewLogRecorder(appLogger)
	emailVerificationService := service.NewEmailVerificationService(
		userRepository,
		leadRepository,
		registrationSessionRepository,
		emailSender,
		analyticsPublisher,
		accessLogRecorder,
		appConfig.Signup,
		appLogger,
	)

	disposableEmailValidator, err := validation.NewDisposableEmailValidator(
		appConfig.Signup.DisposableDomainsFile,
		appConfig.Signup.ExtraDisposableDomains,
	)
	if err != nil {
		appLogger.Error("disposable email blocklist init failed", "err", err)
		os.Exit(1)
	}
	appLogger.Info("disposable email blocklist loaded",
		"domains", disposableEmailValidator.Size(),
	)

	geoResolver := geoip.NewResolver(
		appConfig.Signup.GeoIP.PreferCFIPCountry,
		appConfig.Signup.GeoIP.IPCountryOverrides,
	)
	countrySignupValidator := validation.NewCountrySignupValidator(appConfig.Signup)

	validationChain := validation.NewChain(
		appLogger,
		validation.NewFieldRulesValidator(),
		countrySignupValidator,
		disposableEmailValidator,
		validation.NewRouteRateLimitValidator(registrationSessionRepository),
	)

	emailVerificationController := controller.NewEmailVerificationController(
		emailVerificationService,
		validationChain,
		appLogger,
	)

	emailOTPVerificationService := service.NewEmailOTPVerificationService(
		userRepository,
		leadRepository,
		deviceRepository,
		registrationSessionRepository,
		jwtKeyStore,
		analyticsPublisher,
		accessLogRecorder,
		appLogger,
	)
	emailOTPVerificationController := controller.NewEmailOTPVerificationController(
		emailOTPVerificationService,
		appLogger,
	)

	router := chi.NewRouter()
	router.Use(chimiddleware.RequestID)
	router.Use(chimiddleware.RealIP)
	router.Use(middleware.Recover(appLogger))
	router.Use(middleware.RequestLogger(appLogger))
	router.Use(chimiddleware.Timeout(60 * time.Second))

	router.Get("/healthz", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "application/json")
		_, _ = responseWriter.Write([]byte(`{"status":"ok"}`))
	})

	router.Get("/.well-known/jwks.json", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "application/json")
		jwksJSON, err := rsaKeyStore.JWKSJSON()
		if err != nil {
			responseWriter.WriteHeader(http.StatusInternalServerError)
			_, _ = responseWriter.Write([]byte(`{"error":"jwks_unavailable"}`))
			return
		}
		_, _ = responseWriter.Write(jwksJSON)
	})

	// Kids only — never HMAC secrets. Clients learn which kid is active for signing/encrypt.
	router.Get("/.well-known/security.json", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "application/json")
		meta := signatureKeyStore.PublicMeta()
		meta["active_encrypt_kid"] = rsaKeyStore.ActiveEncryptKid()
		_ = json.NewEncoder(responseWriter).Encode(meta)
	})

	router.Route("/api/v1", func(apiRouter chi.Router) {
		if appConfig.Security.DevPrepareEnabled {
			devPrepareController := controller.NewDevPrepareController(
				rsaKeyStore,
				signatureKeyStore,
				appLogger,
			)
			appLogger.Warn("dev prepare endpoint ENABLED — local/Postman only")
			apiRouter.Post(
				"/dev/prepare-email-verification",
				devPrepareController.PrepareEmailVerification,
			)
			apiRouter.Post(
				"/dev/prepare-email-otp-verification",
				devPrepareController.PrepareEmailOTPVerification,
			)
			apiRouter.Post(
				"/dev/sign-body",
				devPrepareController.SignBody,
			)
		}

		apiRouter.Group(func(secured chi.Router) {
			// Shared: capture → HMAC on raw body
			secured.Use(middleware.CaptureRawBody(appLogger))
			secured.Use(middleware.RequireSignature(signatureKeyStore, appLogger))

			// API-1: RSA decrypt signup PII → device → request email OTP
			secured.Group(func(emailOTPRequest chi.Router) {
				emailOTPRequest.Use(middleware.DecryptEncryptedParams(
					rsaKeyStore, appLogger, middleware.SignupPIIFields...,
				))
				emailOTPRequest.Use(middleware.SetDevice(appLogger, geoResolver))
				emailOTPRequest.Post(
					"/registration/email-verification",
					emailVerificationController.RequestEmailOTP,
				)
			})

			// API-2: plaintext token+OTP (no RSA fields) → device → verify + JWT
			secured.Group(func(emailOTPVerify chi.Router) {
				emailOTPVerify.Use(middleware.DecryptEncryptedParams(rsaKeyStore, appLogger))
				emailOTPVerify.Use(middleware.SetDevice(appLogger, geoResolver))
				emailOTPVerify.Post(
					"/registration/email-otp-verification",
					emailOTPVerificationController.VerifyAndComplete,
				)
			})
		})
	})

	httpServer := &http.Server{
		Addr:         appConfig.Addr(),
		Handler:      router,
		ReadTimeout:  time.Duration(appConfig.Server.ReadTimeoutSec) * time.Second,
		WriteTimeout: time.Duration(appConfig.Server.WriteTimeoutSec) * time.Second,
	}

	go func() {
		appLogger.Info("http listen", "addr", appConfig.Addr())
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			appLogger.Error("server stopped", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	appLogger.Info("shutdown started")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		appLogger.Error("shutdown error", "err", err)
	}
	appLogger.Info("shutdown complete")
}
