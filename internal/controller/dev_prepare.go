package controller

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/platform/rsa"
	"github.com/coindcx/dcx-auth-go/internal/platform/signature"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
)

// DevPrepareController builds encrypted signup bodies + HMAC for local Postman.
// Must only be mounted when security.dev_prepare_enabled=true.
type DevPrepareController struct {
	rsaKeyStore       *rsa.KeyStore
	signatureKeyStore *signature.KeyStore
	logger            *slog.Logger
}

type devPrepareRequest struct {
	FirstName        string `json:"first_name"`
	LastName         string `json:"last_name"`
	Email            string `json:"email"`
	Password         string `json:"password"`
	Purpose          string `json:"purpose"`
	CountryShortName string `json:"country_short_name"`
}

type devPrepareResponse struct {
	Body           string `json:"body"`
	Signature      string `json:"signature"`
	SignatureKid   string `json:"signature_kid"`
	EncryptKid     string `json:"encrypt_kid"`
	PlainEmail     string `json:"plain_email"`
	RequestURLPath string `json:"request_path"`
}

func NewDevPrepareController(
	rsaKeyStore *rsa.KeyStore,
	signatureKeyStore *signature.KeyStore,
	logger *slog.Logger,
) *DevPrepareController {
	return &DevPrepareController{
		rsaKeyStore:       rsaKeyStore,
		signatureKeyStore: signatureKeyStore,
		logger:            logger,
	}
}

// PrepareEmailVerification POST /api/v1/dev/prepare-email-verification
func (controller *DevPrepareController) PrepareEmailVerification(
	responseWriter http.ResponseWriter,
	httpRequest *http.Request,
) {
	steplog.Info(controller.logger, "dev_prepare", "prepare request received",
		"path", httpRequest.URL.Path)

	var request devPrepareRequest
	if err := json.NewDecoder(httpRequest.Body).Decode(&request); err != nil {
		steplog.Warn(controller.logger, "dev_prepare", "json decode failed", "err", err)
		writeJSON(responseWriter, http.StatusBadRequest, map[string]any{
			"code": 400, "status": "error", "message": "Bad Request",
		})
		return
	}

	request.FirstName = strings.TrimSpace(request.FirstName)
	request.LastName = strings.TrimSpace(request.LastName)
	request.Email = strings.TrimSpace(request.Email)
	request.Password = strings.TrimSpace(request.Password)
	if request.FirstName == "" || request.LastName == "" || request.Email == "" || request.Password == "" {
		writeJSON(responseWriter, http.StatusBadRequest, map[string]any{
			"code": 400, "status": "error", "message": "first_name, last_name, email, password required",
		})
		return
	}
	if request.Purpose == "" {
		request.Purpose = "email_verification"
	}
	if request.CountryShortName == "" {
		request.CountryShortName = "IN"
	}

	encryptKid := controller.rsaKeyStore.ActiveEncryptKid()
	encFirst, err := controller.encryptField(request.FirstName, encryptKid)
	if err != nil {
		controller.fail(responseWriter, err)
		return
	}
	encLast, err := controller.encryptField(request.LastName, encryptKid)
	if err != nil {
		controller.fail(responseWriter, err)
		return
	}
	encEmail, err := controller.encryptField(request.Email, encryptKid)
	if err != nil {
		controller.fail(responseWriter, err)
		return
	}
	encPassword, err := controller.encryptField(request.Password, encryptKid)
	if err != nil {
		controller.fail(responseWriter, err)
		return
	}

	userObject := map[string]any{
		"first_name":         encFirst,
		"last_name":          encLast,
		"email":              encEmail,
		"password":           encPassword,
		"purpose":            request.Purpose,
		"country_short_name": request.CountryShortName,
	}

	payload := map[string]any{"user": userObject}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		controller.fail(responseWriter, err)
		return
	}

	digest, signatureKid, err := controller.signatureKeyStore.SignBodyHMAC(bodyBytes, "")
	if err != nil {
		controller.fail(responseWriter, err)
		return
	}

	steplog.Info(controller.logger, "dev_prepare", "RSA encrypt + HMAC ready",
		"email", request.Email,
		"encrypt_kid", encryptKid,
		"signature_kid", signatureKid,
		"body_bytes", len(bodyBytes),
		"sig_preview", steplog.Preview(digest, 16),
	)

	writeJSON(responseWriter, http.StatusOK, devPrepareResponse{
		Body:           string(bodyBytes),
		Signature:      digest,
		SignatureKid:   signatureKid,
		EncryptKid:     encryptKid,
		PlainEmail:     request.Email,
		RequestURLPath: "/api/v1/registration/email-verification",
	})
}

func (controller *DevPrepareController) encryptField(plain, kid string) (string, error) {
	usedKid, ciphertext, err := controller.rsaKeyStore.EncryptForTests(plain, kid)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s.%s", usedKid, ciphertext), nil
}

// PrepareEmailOTPVerification POST /api/v1/dev/prepare-email-otp-verification
// Builds plaintext token+OTP body + HMAC (no RSA — API-2 fields are not encrypted).
func (controller *DevPrepareController) PrepareEmailOTPVerification(
	responseWriter http.ResponseWriter,
	httpRequest *http.Request,
) {
	var request struct {
		Token    string `json:"token"`
		EmailOTP string `json:"email_otp"`
		Purpose  string `json:"purpose"`
		Email    string `json:"email"`
	}
	if err := json.NewDecoder(httpRequest.Body).Decode(&request); err != nil {
		writeJSON(responseWriter, http.StatusBadRequest, map[string]any{
			"code": 400, "status": "error", "message": "Bad Request",
		})
		return
	}
	request.Token = strings.TrimSpace(request.Token)
	request.EmailOTP = strings.TrimSpace(request.EmailOTP)
	if request.Token == "" || request.EmailOTP == "" {
		writeJSON(responseWriter, http.StatusBadRequest, map[string]any{
			"code": 400, "status": "error", "message": "token and email_otp required",
		})
		return
	}
	if request.Purpose == "" {
		request.Purpose = "email_otp_verification"
	}

	userObject := map[string]any{
		"token":     request.Token,
		"email_otp": request.EmailOTP,
		"purpose":   request.Purpose,
	}
	if strings.TrimSpace(request.Email) != "" {
		userObject["email"] = strings.TrimSpace(request.Email)
	}
	bodyBytes, err := json.Marshal(map[string]any{"user": userObject})
	if err != nil {
		controller.fail(responseWriter, err)
		return
	}
	digest, signatureKid, err := controller.signatureKeyStore.SignBodyHMAC(bodyBytes, "")
	if err != nil {
		controller.fail(responseWriter, err)
		return
	}
	steplog.Info(controller.logger, "dev_prepare", "email-otp-verification body ready",
		"signature_kid", signatureKid,
		"token_preview", steplog.Preview(request.Token, 12),
	)
	writeJSON(responseWriter, http.StatusOK, map[string]any{
		"body":           string(bodyBytes),
		"signature":      digest,
		"signature_kid":  signatureKid,
		"request_path":   "/api/v1/registration/email-otp-verification",
	})
}

// SignBody POST /api/v1/dev/sign-body — HMAC an arbitrary raw JSON string (local break-case tests).
func (controller *DevPrepareController) SignBody(
	responseWriter http.ResponseWriter,
	httpRequest *http.Request,
) {
	var request struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(httpRequest.Body).Decode(&request); err != nil || strings.TrimSpace(request.Body) == "" {
		writeJSON(responseWriter, http.StatusBadRequest, map[string]any{
			"code": 400, "status": "error", "message": "body required",
		})
		return
	}
	digest, signatureKid, err := controller.signatureKeyStore.SignBodyHMAC([]byte(request.Body), "")
	if err != nil {
		controller.fail(responseWriter, err)
		return
	}
	steplog.Info(controller.logger, "dev_prepare", "signed raw body",
		"signature_kid", signatureKid,
		"body_bytes", len(request.Body),
	)
	writeJSON(responseWriter, http.StatusOK, map[string]any{
		"signature":     digest,
		"signature_kid": signatureKid,
	})
}

func (controller *DevPrepareController) fail(responseWriter http.ResponseWriter, err error) {
	controller.logger.Error("dev prepare failed", "err", err)
	writeJSON(responseWriter, http.StatusInternalServerError, map[string]any{
		"code": 500, "status": "error", "message": "prepare failed",
	})
}
