# Go Auth — Postgres tables + Redis keys (API-1)

Email-only signup. No phone / mobile registration keys or columns.

## Postgres (Auth DB)

### `users`

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `email` | TEXT | |
| `email_normalized` | TEXT | unique index |
| `password_hash` | TEXT | bcrypt |
| `first_name` | TEXT | |
| `last_name` | TEXT | |
| `account_verified` | BOOL | soft-path suspicious alert if true |
| `eid` | TEXT | email identity hash (nullable) |
| `created_at` / `updated_at` | TIMESTAMPTZ | |

**Seed:** `existing@coindcx.com` (verified) for anti-enum / soft-success.

API-1 **reads** `users` only. API-2 (`email-otp-verification`) **inserts** verified user from signup draft.

### `leads`

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `user_id` | UUID | request token until real user exists |
| `first_name` / `last_name` | TEXT | |
| `email` | TEXT UNIQUE | |
| `country` | TEXT | default IN |
| `referral` / `eid` | TEXT | |
| `source` | TEXT | web/app |
| `status` | TEXT | API-1 `init` → API-2 `verified` |
| `created_at` / `updated_at` | TIMESTAMPTZ | |

API-1: async upsert `status=init` for **new** email only.  
API-2: `UPDATE` lead → `status=verified`, `user_id` = real user UUID.

### `devices`

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | device row id |
| `user_id` | UUID FK → users | |
| `device_token` | TEXT UNIQUE | returned to client (`X-Device-Token`) |
| `device` | TEXT | label e.g. `web::UA…` |
| `ip` | TEXT | |
| `user_agent` | TEXT | |
| `blocked` | BOOL | default false |
| `status` | TEXT | signup → `verified` |
| `source` | TEXT | web/app |
| `session_id` | UUID UNIQUE | same as JWT `sessionId` claim |
| `last_logged_in` | TIMESTAMPTZ | set on bind |
| `session_expire_at` | TIMESTAMPTZ | matches JWT `exp` |
| `created_at` / `updated_at` | TIMESTAMPTZ | |

API-2: create verified device → mint JWT → bind `session_id` + `session_expire_at`.

---

## Redis (prefix `DCX` from config)

Key shape: `{key_prefix}::{purpose}::{entity}`

| Purpose | Key example | Value | TTL | When |
|---|---|---|---|---|
| Email OTP | `DCX::signupRequestEmailOTP::{email}` | OTP string | `otp_ttl_sec` (1500) | after OTP generate |
| Email OTP counter | `DCX::signupRequestEmailOTP::counter::{email}` | incr count | window 25s | ConsumeEmailOTPLimit (max 5) |
| Registration session | `DCX::emailSignupRequestData::{requestToken}` | `init` | `request_ttl_sec` (1500) | new signup |
| Signup draft | `DCX::emailSignupDraft::{requestToken}` | JSON `{first_name,last_name,email,password_hash}` | 1500s | new signup |
| Route rate limit | `DCX::api::v1::registration::email-verification::{email}` | incr count | 300s | validator (max 10) |
| Suspicious alert cooldown | `DCX::suspiciousRegistrationAlert::{userId}` | `1` (SET NX) | 300s | soft existing verified |
| Comms audit pending | `DCX::signupCommsPending::{requestToken}` | HASH field `email` → JSON `{purpose,to,otp,refId,sentAt}` | 1500s | API-1 stage; API-2 take+flush |

API-2 also **deletes** OTP / session / draft / comms keys after success.

**Not in Redis:** HMAC secrets, RSA keys, session JWT secrets (config), country maps (YAML).
