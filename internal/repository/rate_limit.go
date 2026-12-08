package repository

import (
	"context"
	"fmt"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	goredis "github.com/redis/go-redis/v9"
)

// consumeFixedWindow increments a Redis counter with TTL window.
// Returns 429 AppError when count exceeds maxAttempts.
func consumeFixedWindow(
	ctx context.Context,
	redisClient *goredis.Client,
	rateLimitKey string,
	maxAttempts int,
	windowSec int,
) error {
	window := time.Duration(windowSec) * time.Second

	attemptCount, err := redisClient.Incr(ctx, rateLimitKey).Result()
	if err != nil {
		return fmt.Errorf("rate limit incr: %w", err)
	}
	if attemptCount == 1 {
		if err := redisClient.Expire(ctx, rateLimitKey, window).Err(); err != nil {
			return fmt.Errorf("rate limit expire: %w", err)
		}
	}
	if attemptCount > int64(maxAttempts) {
		ttl, _ := redisClient.TTL(ctx, rateLimitKey).Result()
		return domain.NewAppError(
			429,
			formatRateLimitMessage(maxAttempts, windowSec),
			"error",
			fmt.Errorf("%w ttl=%s", domain.ErrRateLimited, ttl.String()),
		)
	}
	return nil
}

func formatRateLimitMessage(maxAttempts, windowSec int) string {
	if windowSec >= 60 && windowSec%60 == 0 {
		return fmt.Sprintf(
			"Maximum %d attempts allowed in %d minutes",
			maxAttempts,
			windowSec/60,
		)
	}
	return fmt.Sprintf(
		"Maximum %d attempts allowed in %d seconds",
		maxAttempts,
		windowSec,
	)
}
