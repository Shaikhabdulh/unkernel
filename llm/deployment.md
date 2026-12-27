# Deployment & Operations Runbook

## Live Target

- **Worker:** `unkernel-web` (`https://unkernel-web.abdulhamid-admin.workers.dev`)
- **Admin:** `https://unkernel-web.abdulhamid-admin.workers.dev/admin`
- **D1 Database:** `unkernel-access` (binding `DB`, region `APAC`)
- **Observability:** enabled in `web/wrangler.jsonc` (`logs.enabled: true`, `invocation_logs: true`, `persist: true`, `head_sampling_rate: 1`, `traces.enabled: false`)

## Required Worker Secrets (Names Only)

Set via `npx --yes wrangler@latest secret put <NAME>` inside `web/` (or Cloudflare Dashboard):

- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `GOOGLE_REDIRECT_URI` (`https://<worker-origin>/api/auth/google/callback`)
- `SESSION_COOKIE_SECRET` (32 random bytes, 64-char hex or base64url; also seals D1 TOTP secrets and salts HMAC IP/recovery hashes)
- `ADMIN_EMAILS` (comma-separated verified Google emails allowed on `/admin`; stored as `secret_text` so `wrangler deploy` never wipes it)

*Do **not** set `ADMIN_TOTP_SECRET` if using self-serve QR enrollment inside `/admin`. Setting a non-empty `ADMIN_TOTP_SECRET` overrides D1 2FA and disables UI rotate/disable/recovery keys.*

## D1 Migrations (All Applied Remotely)

Apply idempotently in order with `wrangler d1 execute` inside `web/`:

```powershell
npx --yes wrangler@latest d1 execute unkernel-access --remote --file migrations/0001_access_log.sql --yes
npx --yes wrangler@latest d1 execute unkernel-access --remote --file migrations/0002_presence_and_2fa.sql --yes
npx --yes wrangler@latest d1 execute unkernel-access --remote --file migrations/0003_admin_2fa_enroll.sql --yes
npx --yes wrangler@latest d1 execute unkernel-access --remote --file migrations/0004_admin_2fa_recovery.sql --yes
```

## Critical Build Rule: ABI-7 vs ABI-9

- `main` uses `KW_ABI_VERSION 9`, while the latest upstream `pithings/unkernel` release (`v0.3.0-261211-8c60aa6`) is **ABI 7**.
- Until `Shaikhabdulh/unkernel` runs **Actions → Release → Run workflow** to publish an ABI-9 release:
  - Do **not** run `pnpm build && npx wrangler deploy` straight from `main`.
  - Deploy from a temporary detached worktree at `8c60aa6`, applying `git diff --binary 2d127d1..HEAD -- web/ js/web/disk.ts` (drop the 2 `termfind`/`termreplay` import lines in `web/src/boot.ts` conflict), set `"KW_RELEASE_REPO": "pithings/unkernel"` in the scratch `web/wrangler.jsonc` only, and build with:
    - `NITRO_PRESET=cloudflare_module`
    - `KW_REPO=pithings/unkernel`
    - `KW_KERNEL_RELEASE=v0.3.0-261211-8c60aa6`
    - `KW_MIRROR=https://unkernel-web.abdulhamid-admin.workers.dev/release`
    - `KW_LOCAL=0`
- Once `Shaikhabdulh/unkernel` publishes an ABI-9 release, switch `KW_RELEASE_REPO` in `web/wrangler.jsonc` (`Shaikhabdulh/unkernel`) and deploy directly from `main`.

## Google OAuth Console Checklist

- API enabled: **Google Drive API**.
- Scope: `openid`, `email`, `profile`, `https://www.googleapis.com/auth/drive.appdata` (non-sensitive; no CASA audit required when moving from Testing to Production).
- Authorized origin: `https://unkernel-web.abdulhamid-admin.workers.dev`.
- Authorized redirect URI: `https://unkernel-web.abdulhamid-admin.workers.dev/api/auth/google/callback`.
- Testing mode caps at 100 listed test users until **Publish app** is clicked after completing Branding.

## Emergency D1 2FA Reset (Wrong Code / Lost Phone / Lockout)

Reset 2FA completely for an admin email (preserves `users` and `access_events`):

```sql
DELETE FROM admin_2fa_guard
WHERE sub = (SELECT sub FROM users WHERE email = '<admin-email>');
```

Or clear only a 15-min lockout:

```sql
UPDATE admin_2fa_guard
SET fails = 0, locked_until = 0
WHERE sub = (SELECT sub FROM users WHERE email = '<admin-email>');
```

## Security & Pre-Push Checks

```powershell
# Unit tests (admin, QR, TOTP, recovery, presence, obs-log, proxies, Drive, profiles)
node --test web/test/admin-access.test.ts web/test/obs-log.test.ts web/test/deb-proxy.test.ts web/test/drive-autosave.test.ts web/test/release-proxy.test.ts web/test/auth-crypto.test.ts web/test/profiles.test.ts web/test/session-compat.test.ts web/test/archive.test.ts web/test/drive-backup.test.ts web/test/autosuspend.test.ts web/test/data-disk-identity.test.ts web/test/opfs-disk.test.ts

# Strict TypeScript check
Push-Location web; npx --yes pnpm@12.14.0 typecheck; Pop-Location

# Secret scan before every push
gitleaks git --staged --no-banner
```

*Note: rotating `SESSION_COOKIE_SECRET` invalidates existing `kw_auth` cookies, D1-sealed TOTP secrets, and HMAC recovery-key hashes (run the `DELETE FROM admin_2fa_guard` SQL above and re-enroll via QR).*
