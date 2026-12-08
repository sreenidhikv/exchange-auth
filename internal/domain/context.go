package domain

import "context"

type contextKey string

const (
	ContextKeyRawBody       contextKey = "raw_body"
	ContextKeyDeviceDetails contextKey = "device_details"
)

func WithRawBody(ctx context.Context, rawBody []byte) context.Context {
	return context.WithValue(ctx, ContextKeyRawBody, rawBody)
}

func RawBodyFromContext(ctx context.Context) ([]byte, bool) {
	rawBody, ok := ctx.Value(ContextKeyRawBody).([]byte)
	return rawBody, ok
}

func WithDeviceDetails(ctx context.Context, deviceDetails DeviceDetails) context.Context {
	return context.WithValue(ctx, ContextKeyDeviceDetails, deviceDetails)
}

func DeviceDetailsFromContext(ctx context.Context) (DeviceDetails, bool) {
	deviceDetails, ok := ctx.Value(ContextKeyDeviceDetails).(DeviceDetails)
	return deviceDetails, ok
}
