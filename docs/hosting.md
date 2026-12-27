---
icon: ph:cloud-duotone
title: Hosting & Admin
---

# Multi-user Hosting, Google Drive Backups & Admin Panel

This fork (`Shaikhabdulh/unkernel`) extends upstream unkernel with optional Google sign-in, isolated multi-user browser profiles, backup-only Google Drive sync, same-origin Debian/release proxies, live presence, structured security logging, and a 2FA-protected `/admin` dashboard running on **Cloudflare Workers with Static Assets + D1**.

For AI/LLM context and architecture handoff files, see [llm/index.md](../llm/index.md).

## Features

- **Pre-boot login gate** (`LoginGate.tsx`): Choose **Continue with Google** (with optional Drive backup restore) or **Continue locally** (no account required).
- **Isolated profiles**: Default profile uses `kwdata`; additional profiles isolate `/data`, snapshots, and settings under `kwdata-u-<id>`.
- **Portable & safe backups**: Export/import `.kwsparse.gz` (works across machines/releases) or `.kwprofile`; live RAM snapshots resume only on matching release/settings/CPU count.
- **Google Drive sync (`drive.appdata`)**: One backup per profile stored in the user's hidden Drive App Data folder (never reads personal `My Drive` files), with:
  - Per-profile auto-save (`Off` or `15m`; auto-enables `15m` after first Save/Restore unless explicitly turned off).
  - SHA-256 skip-if-unchanged (0 API calls when idle) and automatic backoff on HTTP `429`/offline.
  - Floating top-right loader pill during Drive uploads/restores.
  - **Suspend → Drive prompt**: Clicking **Suspend** asks whether to upload `/data` to Drive (or sign in first) before suspending locally.
  - Full orphan-sweeping delete, download, and exact + relative timestamps.
- **Same-origin proxies**:
  - `/release/**` streams GitHub Release kernel/distro assets with `Range` (`206`) and `CORP: same-origin` headers.
  - `/deb/**` proxies Debian `apt` repositories (`debian/` and `debian-security/`) so `apt update` and `apt install` work on custom origins.
- **Admin dashboard (`/admin`)**:
  - Live users counter (5-min active window, deduplicated across tabs, split signed-in vs guests), KPI summary, pure-CSS 24h hourly activity chart, countries breakdown, parsed device names, event filter pills, **Auto 30s** refresh.
  - **Self-serve QR code 2FA**: Generated privately as inline SVG (no external QR APIs), stored AES-256-GCM encrypted in D1, with **8 single-use HMAC-SHA256 recovery keys** (`XXXX-XXXX`), Copy/Download `.txt`, **Rotate QR**, **New recovery keys**, and **Disable 2FA**.
  - **Clear logs**: Hidden unless 2FA is active and blocked server-side unless 2FA is enabled and verified (`POST /api/admin/events/clear`, requires confirmation modal).
- **Security-only observability logs**: Structured JSON emitted strictly for auth, admin, and proxy error events with allowlisted non-PII fields (`route`, `method`, `status`, `country`, `durationMs`, `reason`).

## Storage & Quota Model

| Resource | Owner / Location | Notes |
| --- | --- | --- |
| Live Linux `/data` disk | User's browser (OPFS / IndexedDB) | Runs at full local speed; stays safe between Drive syncs |
| Cloud backups | Each user's own Google Drive (`drive.appdata`) | Uses the user's Drive quota; manage via **Drive → Settings → Manage apps → unkernel** |
| Drive API rate limits | Direct Drive REST v3 | ~1,000,000 quota units/min per project, ~325,000/min per user (no flat daily cap) |
| Access audit, presence & 2FA | Operator's Cloudflare D1 (`unkernel-access`) | Stores `users`, `access_events`, `presence`, and `admin_2fa_guard` only |

**Never stored in D1:** raw IP addresses (HMAC-SHA256 hashed), passwords, plaintext TOTP secrets, plaintext recovery keys, Google access/refresh tokens, Drive backup files, or anything inside a user's Linux VM.

## Self-Hosting Quick Start

1. **Create D1 database** and set `database_id` in [web/wrangler.jsonc](../web/wrangler.jsonc), then run migrations `0001`–`0004` inside `web/`:
   ```powershell
   npx --yes wrangler@latest d1 execute unkernel-access --remote --file migrations/0001_access_log.sql --yes
   npx --yes wrangler@latest d1 execute unkernel-access --remote --file migrations/0002_presence_and_2fa.sql --yes
   npx --yes wrangler@latest d1 execute unkernel-access --remote --file migrations/0003_admin_2fa_enroll.sql --yes
   npx --yes wrangler@latest d1 execute unkernel-access --remote --file migrations/0004_admin_2fa_recovery.sql --yes
   ```
2. **Configure Google OAuth** (Web application client, Drive API enabled, scope `openid email profile https://www.googleapis.com/auth/drive.appdata`, redirect URI `https://<your-worker>/api/auth/google/callback`).
3. **Set the 5 Worker secrets** (`wrangler secret put <NAME>`):
   - `GOOGLE_CLIENT_ID`
   - `GOOGLE_CLIENT_SECRET`
   - `GOOGLE_REDIRECT_URI`
   - `SESSION_COOKIE_SECRET` (random 32-byte hex/base64url)
   - `ADMIN_EMAILS` (comma-separated verified Google emails)
4. **Build & deploy**: Ensure the built web app matches the kernel release ABI (`v0.3.0-261211-8c60aa6` is ABI 7; `main` is ABI 9 — see [llm/deployment.md](../llm/deployment.md) until your fork publishes its own release).
5. **Enable 2FA**: Open `/admin`, click **Set up 2FA**, scan the QR code, enter the 6-digit code, and save your 8 one-time recovery keys.

## Emergency 2FA Reset

If you lose both your authenticator phone and recovery keys, run this in Cloudflare Dashboard → D1 → `unkernel-access` → **Console** (preserves `users` and `access_events`):

```sql
DELETE FROM admin_2fa_guard
WHERE sub = (SELECT sub FROM users WHERE email = '<admin-email>');
```

Hard-refresh `/admin` afterward to enroll a fresh QR code.
