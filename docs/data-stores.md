# Go Auth — Postgres tables + Redis keys (API-1)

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
| `eid` | TEXT | email identity hash (nullable, unique when set) |
| `phone_number` | TEXT | optional |
| `created_at` / `updated_at` | TIMESTAMPTZ | |

**Seed:** `existing@coindcx.com` (verified) for anti-enum / soft-success.

API-1 **does not insert** into `users` for new signup — only **reads** for existence. User row comes on later signup step.

### `leads`

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `user_id` | UUID | request token until real user exists |
| `first_name` / `last_name` | TEXT | |
| `email` | TEXT UNIQUE | |
| `phone_number` | TEXT | unique when set |
| `country` | TEXT | default IN |
| `referral` / `eid` / `pid` | TEXT | |
| `adjust_device_id` / `apps_flyer_device_id` | TEXT | |
| `source` | TEXT | web/app |
| `status` | TEXT | `init` on API-1 |
| `created_at` / `updated_at` | TIMESTAMPTZ | |

API-1: async upsert `status=init` for **new** email only.

---

## Redis (prefix `DCX` from config)

Key shape: `{key_prefix}::{purpose}::{entity}`

| Purpose | Key example | Value | TTL | When |
|---|---|---|---|---|
| Email OTP | `DCX::signupRequestEmailOTP::{email}` | OTP string | `otp_ttl_sec` (1500) | after OTP generate |
| Email OTP counter | `DCX::signupRequestEmailOTP::counter::{email}` | incr count | window 25s | ConsumeEmailOTPLimit (max 5) |
| Registration session | `DCX::emailMobileSignupRequestData::{requestToken}` | `init` | `request_ttl_sec` (1500) | new signup |
| Signup draft | `DCX::emailMobileSignupDraft::{requestToken}` | JSON `{first_name,last_name,email,password_hash}` | 1500s | new signup |
| Route rate limit | `DCX::api::v1::registration::email-verification::{email}` | incr count | 300s | validator (max 10) |
| Suspicious alert cooldown | `DCX::suspiciousRegistrationAlert::{userId}` | `1` (SET NX) | 300s | soft existing verified |
| Comms audit pending | `DCX::signupCommsPending::{requestToken}` | HASH field `email` → JSON `{purpose,to,otp,refId,sentAt}` | 1500s | after OTP send; flush later on user create |

**Not in Redis:** HMAC secrets, RSA keys (config/files), country maps (YAML).
