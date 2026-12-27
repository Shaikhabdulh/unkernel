# unkernel Fork — LLM Context Index

Compact map of everything added on this fork (`Shaikhabdulh/unkernel`) on top of upstream `pithings/unkernel`, so any LLM or contributor can resume work with full context and zero secret leakage.

## Context Map

| File | Covers |
| --- | --- |
| [architecture.md](./architecture.md) | System architecture: Google OAuth + PKCE, Drive `appDataFolder` backups, multi-user profiles, `/release` & `/deb` proxies, live presence, D1 schema (`0001`–`0004`), self-serve QR TOTP 2FA + recovery keys, observability logs |
| [deployment.md](./deployment.md) | Cloudflare Workers + D1 setup, required secrets (names only), ABI-7 vs ABI-9 build rule, Google OAuth settings, emergency D1 2FA reset SQL, `gitleaks` check |
| [status.md](./status.md) | Summary of everything implemented and deployed live, known quirks/engine gotchas, verification baseline, and open optional follow-ups |

## Related Repo Docs

- [../docs/hosting.md](../docs/hosting.md) — User- and operator-facing guide to multi-user hosting, Google Drive backups, quotas, and `/admin`
- [../docs/index.md](../docs/index.md) — Docs site introduction page (links to `hosting.md` and this `llm/` folder)
- [../README.md](../README.md) — Upstream overview + link to fork multi-user hosting & LLM docs
- [../AGENTS.md](../AGENTS.md) — Upstream repository invariants and area guides (`.agents/`)
- [../docs/superpowers/specs/2026-12-27-multi-user-sessions-design.md](../docs/superpowers/specs/2026-12-27-multi-user-sessions-design.md) — Original multi-user session design spec
- [../docs/superpowers/plans/2026-12-27-login-drive-multi-user-sessions.md](../docs/superpowers/plans/2026-12-27-login-drive-multi-user-sessions.md) — Original login + Drive implementation plan

## Key Source Files Added / Modified on This Fork

### Server & Edge (`web/server/`)

- `auth-crypto.ts` — Stateless Web Crypto AES-256-GCM cookie sealing, PKCE S256, CSRF state, safe `returnTo`
- `auth-google-handler.ts` / `auth-google.ts` — `GET /status`, `GET /start`, `GET /callback`, `POST /token`, `POST /logout` (logs to D1; clears presence on sign-out)
- `access-db.ts` — D1 writer for auth events, presence, and 2FA guard; strictly `SELECT`-only query helpers for `/api/admin/{overview,users,events}`
- `totp.ts` — Zero-dependency RFC 6238 TOTP (Base32 encode/decode, ±1 step, replay check) + single-use `XXXX-XXXX` recovery-key HMAC-SHA256 helpers
- `qr.ts` — Zero-dependency ISO/IEC 18004 QR encoder (Byte mode, ECC Level L, Versions 1–6, inline SVG path; keeps secrets off external APIs)
- `presence-handler.ts` / `presence.ts` — `POST /api/presence` heartbeat (`user_sub` derived strictly server-side from `kw_auth`)
- `admin-handler.ts` / `admin-api.ts` — `/api/admin/**` (GET data endpoints, POST `/2fa/{setup,enable,verify,lock,disable,recovery/regenerate}`, POST `/events/clear` gated by verified 2FA)
- `admin-page.ts` / `admin.ts` — Standalone nonce-CSP `/admin` dashboard, 2FA gate (TOTP or recovery key), QR setup modal, Security modal, Clear logs modal
- `release-proxy.ts` / `release.ts` — Same-origin `/release/**` proxy with `Range` and `CORP: same-origin`
- `deb-proxy.ts` / `deb.ts` — Same-origin `/deb/**` Debian apt proxy (`debian/` + `debian-security/`)
- `obs-log.ts` — Production-only, zero-PII structured JSON logger (allowlisted fields only)

### D1 Migrations (`web/migrations/`)

- `0001_access_log.sql` — `users`, `access_events`
- `0002_presence_and_2fa.sql` — `presence`, `admin_2fa_guard`
- `0003_admin_2fa_enroll.sql` — encrypted self-serve TOTP enrollment columns on `admin_2fa_guard`
- `0004_admin_2fa_recovery.sql` — HMAC-SHA256 recovery-key hash array column on `admin_2fa_guard`

### Client (`web/src/`)

- `auth-client.ts` — RAM-only Google access token cache & refresh client (never persisted to storage or Linux)
- `drive-backup.ts` — Google Drive REST v3 `appDataFolder` client (upload/PATCH, list, restore, orphan-sweeping delete)
- `drive-autosave.ts` — Per-profile auto-save (`Off` / `15m`, auto-enabled after first Save/Restore, SHA-256 skip-if-unchanged, backoff) + UI pub/sub
- `profiles.ts`, `profile-storage.ts`, `archive.ts`, `session-compat.ts` — Isolated multi-user profiles (`kwdata` default, `kwdata-u-<id>`), portable `.kwsparse.gz` / `.kwprofile` archives, snapshot compatibility checks
- `presence.ts` — Lightweight per-tab visibility-aware heartbeat to `/api/presence`
- `components/LoginGate.tsx`, `components/SessionProfiles.tsx`, `components/DriveActivity.tsx`, `components/SuspendDriveDialog.tsx` — Pre-boot login screen, Settings Session UI, floating top-right Drive loader pill, Suspend → Drive dialog

### Helpers & Config

- `web/scripts/gen-totp.mjs` — Optional local CLI Base32 TOTP generator (not needed when enrolling via `/admin` QR)
- `web/wrangler.jsonc` — Cloudflare Workers + Static Assets, D1 binding `DB` (`unkernel-access`), `observability` config
- `web/test/` — Unit tests (`admin-access`, `obs-log`, `deb-proxy`, `drive-autosave`, `release-proxy`, `auth-crypto`, `profiles`, `session-compat`, `archive`, `drive-backup`, etc.)

## Hard Rules (Always Keep)

- Never commit, echo, or log secrets (`GOOGLE_CLIENT_SECRET`, `SESSION_COOKIE_SECRET`, API tokens, `ADMIN_TOTP_SECRET`, raw recovery keys, or user emails in structured logs).
- Run `gitleaks` before pushing any commit.
- Never clear `kwdisk/kwdata-v1` (OPFS) or `kwdisk:kwdata-v1` (IndexedDB) implicitly in code or tests.
- Keep `GET /api/admin/{overview,users,events}` strictly `SELECT`-only, and keep `POST /api/admin/events/clear` gated behind active + verified 2FA.
- Never run `pnpm build && npx wrangler deploy` directly from `main` while `Shaikhabdulh/unkernel` has no ABI-9 release (see [deployment.md](./deployment.md)).
