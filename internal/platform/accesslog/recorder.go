package accesslog

import (
	"context"
	"log/slog"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/domain"
)

// Event is one security/audit access log entry (Node produceAccessLogs → AccessLogs).
type Event struct {
	UserID      string
	ParentID    string
	ParentType  string
	Description string
	EventName   string
	Status      string
	Device      domain.DeviceDetails
	HappenedAt  time.Time
}

// Recorder records security access logs (who did what, from where).
// Not product analytics — compliance / fraud / support investigation trail.
type Recorder interface {
	Record(ctx context.Context, event Event) error
}

// LogRecorder writes access logs locally. Swap for audit DB / Kafka later.
type LogRecorder struct {
	logger *slog.Logger
}

func NewLogRecorder(logger *slog.Logger) *LogRecorder {
	return &LogRecorder{logger: logger}
}

func (recorder *LogRecorder) Record(ctx context.Context, event Event) error {
	happenedAt := event.HappenedAt
	if happenedAt.IsZero() {
		happenedAt = time.Now().UTC()
	}
	recorder.logger.Info("access log",
		"user_id", event.UserID,
		"parent_id", event.ParentID,
		"parent_type", event.ParentType,
		"description", event.Description,
		"event", event.EventName,
		"status", event.Status,
		"ip", event.Device.IPAddress,
		"source", event.Device.Source,
		"country", event.Device.CountryCode,
		"happened_at", happenedAt,
	)
	return nil
}
