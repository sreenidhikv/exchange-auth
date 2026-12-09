# dcx-auth-go

Go rewrite of CoinDCX Auth registration (starts with API-1 `POST /api/v1/registration/email-verification`).

## Local

```bash
docker compose up --build
# or: go run ./cmd/server
```

Config: `configs/config.yaml` (local) / `configs/config.docker.yaml` (compose).

## RSA (always on)

Client **must** RSA-OAEP-256 encrypt `first_name`, `last_name`, `email`, `password`.  
`pe` / `piie` flags are **not** used — server always decrypts. Email-only signup (no phone fields).

- Format: `kid.<base64>` (or bare base64 + `X-Encryption-Kid`)
- Public keys: `GET /.well-known/jwks.json`
- HMAC signs the **encrypted** body (before server decrypt)

Local encrypt helper:

```bash
go run ./cmd/rsa-encrypt -public keys/rsa-2024-a.pub.pem -kid 2024-a -text 'ok@coindcx.com'
```

### Postman

1. Import `postman/local.postman_environment.json`
2. Import **`postman/email-verification-cases.postman_collection.json`** (happy + every break case)
3. Select env **dcx-auth-go local** → run each request
4. Watch Console + `docker compose logs -f app` (`step=` field)

Local helpers (dev only):  
`POST /api/v1/dev/prepare-email-verification` · `POST /api/v1/dev/prepare-email-otp-verification` · `POST /api/v1/dev/sign-body`

### Signup APIs

| Step | Path | Result |
|------|------|--------|
| API-1 | `POST /api/v1/registration/email-verification` | email OTP + `token` |
| API-2 | `POST /api/v1/registration/email-otp-verification` | verify OTP → create user → session JWT (`auth_token`) |

Session JWT = **HS256 + kid** (`security.jwt_secrets`). Headers: `X-Authentication`, `X-Device-Token`.

Tables + Redis: **`docs/data-stores.md`**

## SMTP (real email)

Yes — keep sending **inside this service**.

- Interface: `internal/platform/email.Sender`
- Dev today: `LogSender` (OTP in logs)
- Prod later: `SMTPSender` (or SES) implementing same interface — still owned by Auth, not a separate microservice

No need for a dedicated mail service for signup OTP unless ops force shared mail gateway.

## Signup lead

Yes — **Auth DB upsert** on `leads` (migration `003_leads.sql`).

- Fire-and-forget on new email verification (`status=init`, `user_id` = request token until real user exists)
- Funnel advances on later purposes (`email_verified`, …)

## Comms audit

Staged in Redis (`signupCommsPending::{requestToken}`) until user exists, then flush into Communications (same idea as Node `SignupCommsAuditService`). Stage is wired on OTP send; flush lands when final signup creates the user.

## Analytics

Product events (`otp_requested`, …) via `internal/platform/analytics.Publisher`. Dev = log publisher; swap Mixpanel/Segment later. Separate from access logs.

## Access logs — what for?

**Security / audit trail**, not product analytics.

Answers: who did what, from which IP/device/country, success/failure (`user::registration_otp_sent`, suspicious signup, login, …).

Node → `AccessLogService` / audit store. Go today → `accesslog.LogRecorder` (logs). Later → audit DB or Kafka. Used for fraud, support, compliance — not funnel dashboards.

## MaxMind / geo for dev

Do **not** need a real `.mmdb` for local:

1. Prefer CDN headers: `CF-IPCountry`, `CloudFront-Viewer-Country`, `X-Country-Code`
2. Or set `signup.geoip.ip_country_overrides` in YAML: `"127.0.0.1": "IN"`
3. Curl test: `-H "CF-IPCountry: CU"` to hit block path

Prod later: drop GeoLite2/GeoIP2 `.mmdb` under `data/`, wire `geoip.Resolver.SetIPLookup`. Optional path in config when you add it.

## Still open (API-1)

- Real SMTP implementation behind `Sender`
- Comms audit **flush** on user create
- Mixpanel/Kafka publishers
- `resend_email_otp`
- Captcha (optional)
- Core create-user sync (stub/log for now)
- JWT verify middleware (check `session_id` still on devices row)
