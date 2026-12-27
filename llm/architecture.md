# Architecture (Multi-user Hosting, Drive Backups & Admin)

## High-Level Flow

- **Browser VM** runs unmodified aarch64 Linux (Alpine / Debian) entirely client-side on WebAssembly + JSPI, keeping live state in local OPFS (`kwdisk/kwdata-v1`) or IndexedDB (`kwdisk:kwdata-v1`).
- **Cloudflare Worker (`unkernel-web`)** serves the static SPA via Static Assets plus thin serverless endpoints on the **same origin** so `HttpOnly` cookies, `COOP: same-origin`, `COEP: require-corp`, and D1 work cleanly with zero CORS issues.

## Components

### 1. Google OAuth 2.0 + PKCE (`web/server/auth-crypto.ts`, `auth-google-handler.ts`)

- Scopes: `openid email profile https://www.googleapis.com/auth/drive.appdata`.
- `kw_auth` cookie: AES-256-GCM sealed (`v1.<iv>.<tag>.<ct>`), `HttpOnly`, `Secure` on HTTPS, `SameSite=Lax`, 30-day max age. Holds the Google refresh token server-side inside the encrypted cookie (no server-side token table).
- Browser access tokens live **only in module RAM** (`web/src/auth-client.ts`) and are never written to `localStorage`, `sessionStorage`, snapshots, or guest Linux memory.
- `email_verified === false` is rejected during OAuth callback; `isAdminSession()` requires `emailVerified === true` and membership in `ADMIN_EMAILS`.

### 2. Google Drive Backups & Multi-user Profiles

- **Profiles (`profiles.ts`, `profile-storage.ts`):** Default profile maps to legacy `kwdata`; additional profiles isolate disk, snapshot, and settings under `kwdata-u-<id>`.
- **Archives (`archive.ts`, `session-compat.ts`):** `.kwsparse.gz` disk images work across devices/releases; live RAM snapshots are tagged and safely skipped if release/settings/CPU count mismatch.
- **Drive sync (`drive-backup.ts`):** Stores one backup per profile inside the user's hidden **`appDataFolder`** (`drive.appdata` non-sensitive scope; never reads personal `My Drive` files). Delete removes manifest first and sweeps orphaned files matching `appProperties.kwProfileId`.
- **Auto-save (`drive-autosave.ts`):** `Off` or `15m` per profile (auto-enabled to `15m` on first manual Save or Restore unless the user explicitly chose `Off`). Skips unchanged disks via SHA-256 (0 API calls) and backs off automatically on HTTP `429`/offline.
- **UI:** Floating top-right `<DriveActivityPill />` and `<SuspendDriveDialog />` (offers **Save to Drive & Suspend**, **Suspend locally**, or **Sign in with Google** before suspending).

### 3. Same-Origin Proxies

- **`/release/**` (`release-proxy.ts`):** Proxies GitHub Release kernel/distro assets with `Range` (`206`) support and `Cross-Origin-Resource-Policy: same-origin` because `mirror.unkernel.dev` returns `403` for `*.workers.dev`.
- **`/deb/**` (`deb-proxy.ts`):** Proxies `deb.debian.org` (`debian/` and `debian-security/`) so `apt update` and `apt install` work on non-`unkernel.dev` origins without a Wisp relay.

### 4. Live Presence (`presence-handler.ts`, `web/src/presence.ts`)

- Tab stores a random `session_id` in `sessionStorage` and pings `POST /api/presence` on load, every 3 min while visible, and `{ leave: true }` via `sendBeacon` on `pagehide`.
- Server derives `user_sub` strictly from verified `kw_auth` (ignores client body `userSub`).
- 5-min active window deduplicates multiple tabs of one signed-in user into 1 live person (showing tab count separately). Rows > 1 h old are pruned opportunistically; sign-out deletes rows for `user_sub`.

### 5. Cloudflare D1 Schema (`unkernel-access`)

| Table | Migration | Columns | Purpose |
| --- | --- | --- | --- |
| `users` | `0001` | `sub` (PK), `email`, `name`, `picture`, `first_seen_at`, `last_seen_at`, `sign_in_count`, `refresh_count`, `last_event`, `last_country`, `last_ip_hash`, `last_user_agent` | Summary row per signed-in Google account |
| `access_events` | `0001` | `id`, `user_sub` (FK), `event` (`sign_in` \| `token_refresh` \| `sign_out`), `at`, `country`, `ip_hash`, `user_agent` | Append-only auth audit log |
| `presence` | `0002` | `session_id` (PK), `user_sub`, `country`, `last_seen_at` | Ephemeral live user counter |
| `admin_2fa_guard` | `0002`–`0004` | `sub` (PK), `fails`, `locked_until`, `last_step`, `totp_enabled`, `totp_sealed`, `totp_pending_sealed`, `totp_updated_at`, `totp_recovery_hashes` | Lockout, TOTP replay guard, AES-256-GCM sealed secret, HMAC-SHA256 recovery-key hashes |

**Never stored in D1:** raw IP addresses, passwords, plaintext TOTP secrets, plaintext recovery keys, Google access/refresh tokens, Drive files, or Linux guest files.

### 6. Admin Panel & 2FA (`/admin`, `/api/admin/**`)

- Standalone HTML with strict nonce CSP (`default-src 'none'; script-src 'nonce-…'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`), DOM `textContent` / `createElementNS` rendering only (zero `innerHTML`).
- `GET /api/admin/{overview,users,events}` are strictly `SELECT`-only.
- **2FA:** Optional `ADMIN_TOTP_SECRET` env override wins when non-empty; otherwise self-serve D1 enrollment via inline SVG QR code (`qr.ts`, ISO/IEC 18004 Byte mode ECC-L Versions 1–6). Verified session stored in `kw_admin_2fa` (`HttpOnly`, `Secure`, `SameSite=Strict`, 12 h TTL, bound to `sub` + `email`). 5 bad codes lock for 15 min; same 30s TOTP step cannot be replayed.
- **Recovery keys:** Enabling or regenerating issues 8 single-use `XXXX-XXXX` keys (40 bits each), stored only as HMAC-SHA256 hashes bound to `sub` + `SESSION_COOKIE_SECRET`.
- **Clear logs:** `POST /api/admin/events/clear` deletes rows from `access_events` (preserving `users`), hidden in UI unless 2FA is active and rejected with `403` server-side unless 2FA is enabled and verified, requires same-origin CSRF check + `{ "confirm": "CLEAR" }`.

### 7. Why `/admin` Stays on the Same Worker (Not Separate Pages)

`/admin` relies on same-origin `HttpOnly` cookies (`kw_auth`, `kw_admin_2fa`), D1 binding (`DB`), `SESSION_COOKIE_SECRET`, and server routes (`/api/admin/*`). Moving it to a separate Cloudflare Pages domain would break `SameSite=Strict` cookies and duplicate secrets, bindings, and OAuth redirect URIs while gaining no isolation beyond what Workers already provides.

### 8. Observability (`web/server/obs-log.ts`)

- Structured JSON emitted only on security/error/auth-state events (`auth.login.*`, `auth.token.denied`, `auth.logout`, `auth.d1_error`, `admin.denied`, `admin.page_denied`, `admin.2fa.*`, `admin.events.cleared`, `admin.error`, `proxy.upstream_error`).
- Strict allowlist: `route` (strips `?`/`#`), `method`, `status`, `country`, `durationMs`, `reason` (max 120 chars). Zero PII or secret fields; normal `200`/`206` asset streams emit nothing.
