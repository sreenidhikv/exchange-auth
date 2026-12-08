package signature

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// ComputeBodyHMAC builds a stable HMAC over sorted JSON object keys.
func ComputeBodyHMAC(rawBody []byte, secret string) (string, error) {
	canonical, err := canonicalJSON(rawBody)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(canonical)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func canonicalJSON(rawBody []byte) ([]byte, error) {
	trimmed := bytesTrimSpace(rawBody)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return []byte{}, nil
	}

	var payload any
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return nil, fmt.Errorf("signature json: %w", err)
	}
	normalized := sortValue(payload)
	return json.Marshal(normalized)
}

func sortValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		ordered := make(map[string]any, len(typed))
		for _, key := range keys {
			ordered[key] = sortValue(typed[key])
		}
		return ordered
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index] = sortValue(item)
		}
		return out
	default:
		return value
	}
}

func bytesTrimSpace(raw []byte) []byte {
	start := 0
	end := len(raw)
	for start < end && (raw[start] == ' ' || raw[start] == '\n' || raw[start] == '\r' || raw[start] == '\t') {
		start++
	}
	for end > start && (raw[end-1] == ' ' || raw[end-1] == '\n' || raw[end-1] == '\r' || raw[end-1] == '\t') {
		end--
	}
	return raw[start:end]
}
