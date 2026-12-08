#!/usr/bin/env bash
# Build RSA-encrypted body + HMAC, print curl, and write Postman env files.
#
# Usage:
#   ./scripts/postman-curl.sh [email]
#   ./scripts/postman-curl.sh                 # random email
#   ./scripts/postman-curl.sh me@coindcx.com
#
# Postman:
#   1) Run this script
#   2) Import postman/email-verification.postman_collection.json
#   3) Import postman/local.postman_environment.json (overwrite each run)
#   4) Select env "dcx-auth-go local" → Send
set -euo pipefail
cd "$(dirname "$0")/.."

EMAIL="${1:-postman$(date +%s)@coindcx.com}"
KID="${ENCRYPT_KID:-2024-a}"
PUB="${ENCRYPT_PUB:-keys/rsa-2024-a.pub.pem}"
SIG_KID="${SIGNATURE_KID:-sig-2024-a}"
SIG_SECRET="${SIGNATURE_SECRET:-signature_hmac_secret_dev_only_change_me}"
BASE_URL="${BASE_URL:-http://localhost:8080}"

mkdir -p postman

FN=$(go run ./cmd/rsa-encrypt -public "$PUB" -kid "$KID" -text 'Test')
LN=$(go run ./cmd/rsa-encrypt -public "$PUB" -kid "$KID" -text 'User')
EM=$(go run ./cmd/rsa-encrypt -public "$PUB" -kid "$KID" -text "$EMAIL")
PW=$(go run ./cmd/rsa-encrypt -public "$PUB" -kid "$KID" -text 'Password1!')

# Exact body string used for both HMAC and HTTP --data (must match).
BODY=$(printf '%s' "{\"user\":{\"first_name\":\"$FN\",\"last_name\":\"$LN\",\"email\":\"$EM\",\"password\":\"$PW\",\"purpose\":\"email_verification\",\"country_short_name\":\"IN\"}}")
SIG=$(go run ./cmd/signature-hmac -kid "$SIG_KID" -secret "$SIG_SECRET" -body "$BODY" 2>/dev/null)

printf '%s' "$BODY" > postman/body.json

# Escape BODY for JSON environment value.
BODY_JSON=$(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' <<<"$BODY")

cat > postman/local.postman_environment.json <<EOF
{
  "id": "dcx-auth-go-local",
  "name": "dcx-auth-go local",
  "values": [
    { "key": "base_url", "value": "${BASE_URL}", "type": "default", "enabled": true },
    { "key": "signature_kid", "value": "${SIG_KID}", "type": "default", "enabled": true },
    { "key": "hmac_signature", "value": "${SIG}", "type": "secret", "enabled": true },
    { "key": "encrypted_body", "value": ${BODY_JSON}, "type": "default", "enabled": true },
    { "key": "cf_ip_country", "value": "IN", "type": "default", "enabled": true },
    { "key": "plain_email", "value": "${EMAIL}", "type": "default", "enabled": true }
  ],
  "_postman_variable_scope": "environment"
}
EOF

cat <<EOF
# --- BODY + SIG (same as script) ---
# BODY=\$(printf '%s' "{\"user\":{\"first_name\":\"\$FN\",\"last_name\":\"\$LN\",\"email\":\"\$EM\",\"password\":\"\$PW\",\"purpose\":\"email_verification\",\"country_short_name\":\"IN\"}}")
# SIG=\$(go run ./cmd/signature-hmac -kid "\$SIG_KID" -secret "\$SIG_SECRET" -body "\$BODY" 2>/dev/null)

# plain email: ${EMAIL}
# wrote: postman/body.json
# wrote: postman/local.postman_environment.json

# --- curl (Import → Raw text in Postman) ---
curl --location '${BASE_URL}/api/v1/registration/email-verification' \\
  --header 'Content-Type: application/json' \\
  --header 'User-Agent: PostmanRuntime/7.0' \\
  --header 'X-Source: web' \\
  --header 'X-Signature-Kid: ${SIG_KID}' \\
  --header 'X-Signature: ${SIG}' \\
  --header 'CF-IPCountry: IN' \\
  --data '${BODY}'
EOF
