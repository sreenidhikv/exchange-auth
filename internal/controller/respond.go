package controller

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
)

func writeJSON(responseWriter http.ResponseWriter, httpStatus int, body any) {
	responseWriter.Header().Set("Content-Type", "application/json")
	responseWriter.WriteHeader(httpStatus)
	_ = json.NewEncoder(responseWriter).Encode(body)
}

func writeAppError(
	responseWriter http.ResponseWriter,
	logger *slog.Logger,
	requestID string,
	err error,
) {
	var appError *domain.AppError
	if errors.As(err, &appError) {
		steplog.Warn(logger, "controller", "request failed with AppError",
			"request_id", requestID,
			"code", appError.Code,
			"message", appError.Message,
			"err", appError.Err,
		)
		httpStatus := appError.Code
		if httpStatus < 400 || httpStatus > 599 {
			httpStatus = http.StatusUnprocessableEntity
		}
		writeJSON(responseWriter, httpStatus, dto.ErrorResponse{
			Code:    appError.Code,
			Status:  appError.Status,
			Message: appError.Message,
		})
		return
	}

	steplog.Error(logger, "controller", "unexpected error",
		"request_id", requestID, "err", err)
	writeJSON(responseWriter, http.StatusUnprocessableEntity, dto.ErrorResponse{
		Code:    422,
		Status:  "error",
		Message: "Invalid Request",
	})
}
