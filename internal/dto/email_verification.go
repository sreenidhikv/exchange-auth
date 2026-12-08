package dto

// EmailVerificationRequest is the HTTP body for starting email signup.
type EmailVerificationRequest struct {
	User EmailVerificationUser `json:"user" validate:"required"`
}

// EmailVerificationUser is the nested user payload (JSON stays snake_case for clients).
type EmailVerificationUser struct {
	FirstName             string `json:"first_name" validate:"required,min=1,max=30"`
	LastName              string `json:"last_name" validate:"required,min=1,max=30"`
	Email                 string `json:"email" validate:"required,email,min=5,max=64"`
	Password              string `json:"password" validate:"required,min=8,max=128"`
	Purpose               string `json:"purpose" validate:"required,eq=email_verification"`
	CountryShortName      string `json:"country_short_name" validate:"omitempty,len=2"`
	PhoneCountryShortName string `json:"phone_country_short_name" validate:"omitempty,len=2"`
	// first_name, last_name, email, password MUST be RSA-OAEP-256 ciphertext (kid.base64).
	// pe/piie flags are not part of the contract — middleware always decrypts.
}

// EmailVerificationResponse is returned for both OTP-sent and soft anti-enum success.
type EmailVerificationResponse struct {
	Code    int    `json:"code"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
	Token   string `json:"token,omitempty"`
}

// ErrorResponse is the standard API error body.
type ErrorResponse struct {
	Code    int    `json:"code"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

// SignupDraft is persisted under the request token for later signup steps.
type SignupDraft struct {
	FirstName    string `json:"first_name"`
	LastName     string `json:"last_name"`
	Email        string `json:"email"`
	PasswordHash string `json:"password_hash"`
}
