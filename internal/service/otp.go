package service

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

func generateNumericOTP(length int) (string, error) {
	if length <= 0 {
		return "", fmt.Errorf("invalid otp length")
	}

	otpDigits := make([]byte, length)
	for index := 0; index < length; index++ {
		digit, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", fmt.Errorf("otp entropy: %w", err)
		}
		otpDigits[index] = byte('0' + digit.Int64())
	}
	return string(otpDigits), nil
}
