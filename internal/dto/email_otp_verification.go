package dto

// EmailOTPVerificationRequest completes signup: verify email OTP + mint session JWT.
type EmailOTPVerificationRequest struct {
	User EmailOTPVerificationUser `json:"user" validate:"required"`
}

// EmailOTPVerificationUser is plaintext after middleware (token + OTP; no RSA PII).
type EmailOTPVerificationUser struct {
	Token    string `json:"token" validate:"required,uuid"`
	EmailOTP string `json:"email_otp" validate:"required,len=6,numeric"`
	Purpose  string `json:"purpose" validate:"required,eq=email_otp_verification"`
	Email    string `json:"email" validate:"omitempty,email"`
}

// EmailOTPVerificationResponse is returned after successful signup completion.
type EmailOTPVerificationResponse struct {
	Code        int            `json:"code"`
	Status      string         `json:"status"`
	Message     string         `json:"message"`
	Data        string         `json:"data,omitempty"`
	AuthToken   string         `json:"auth_token,omitempty"`
	DeviceToken string         `json:"device_token,omitempty"`
	User        *SignupUserView `json:"user,omitempty"`
}

// SignupUserView is the safe user summary returned with the session JWT.
type SignupUserView struct {
	UserID    string `json:"user_id"`
	Email     string `json:"email"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}
