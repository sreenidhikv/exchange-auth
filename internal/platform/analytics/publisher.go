package analytics

import (
	"context"
	"log/slog"
)

// Publisher pushes product analytics events (Node AnalyticsUtil → Mixpanel/etc).
type Publisher interface {
	Track(ctx context.Context, userID, event string, properties map[string]any) error
}

// LogPublisher writes events to logs for local/dev. Swap for Mixpanel later.
type LogPublisher struct {
	logger *slog.Logger
}

func NewLogPublisher(logger *slog.Logger) *LogPublisher {
	return &LogPublisher{logger: logger}
}

func (publisher *LogPublisher) Track(
	ctx context.Context,
	userID, event string,
	properties map[string]any,
) error {
	publisher.logger.Info("analytics event",
		"user_id", userID,
		"event", event,
		"properties", properties,
	)
	return nil
}
