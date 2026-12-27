<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Pooya Parsa <pooya@pi0.io> -->
# Multi-User Profiles, Google Login & Drive Backup Design

Date: 2026-12-27
Status: Draft (updated for login page + backup-only Google Drive sync)

## Intent & Why

unkernel currently stores one browser-local data disk (`kwdata-v1`) and one VM snapshot (`kwsnap:session-v2`), with no sign-in or cloud backup. Two problems follow:

1. **Fragile saves across machines/configs:** A VM snapshot only restores if the kernel build (`linux_banner` / `kernelUrl`), CPU count, distro image, device flags, GPU state (`virtio-gpu`), and disk write generation (`uid` + `gen`) all match exactly.
2. **Single user on one browser:** Storage keys (`kwdisk:kwdata-v1`, `kwdisk/kwdata-v1`, `kwsnap:session-v2`, lock `kwdisk:kwdata`, `kw.settings`, `kw.tailscale`) are hardcoded to one user on one device.

This design solves both with the simplest, lowest-cost architecture:
- **Work locally at full speed** (OPFS / IndexedDB `/data`, zero API calls while Linux runs).
- **Backup & restore via the user's own Google Drive** (backup-only, ~3–6 API calls per save/load — stays inside Google's free 5,000 req/day Standard Tier; no live 9p Drive mount).
- **Stateless auth-only backend** (tiny Nitro routes in `web/server/` using OAuth 2.0 + PKCE and an AES-256-GCM encrypted `HttpOnly` cookie — **no database, no R2, no file proxying**).
- **Simple pre-boot `<LoginGate />` screen** offering **Continue with Google** or **Continue locally**, before downloading/booting the kernel.
- **Portable storage as source of truth** (`manifest.json` + `data.kwsparse.gz`), with **at most one optional VM snapshot** (`session.kwsnap`) per profile that automatically falls back cleanly to booting fresh onto `/data` whenever a machine is incompatible.

## Goals, Non-Goals, and Anti-Goals

### Goals
- Clean pre-boot login screen (`LoginGate.tsx`) rendered after `preflight()` passes and before `boot.ts` loads.
- Stateless Google OAuth 2.0 + PKCE login (`web/server/` Nitro routes, zero backend DB, works cleanly with `COOP: same-origin` via full-page redirect).
- Multiple isolated local profiles per browser (`"default"` maps to legacy `"kwdata"`; additional profiles use `kwdata-u-<id>`), runnable concurrently in separate tabs via per-profile Web Locks.
- Backup-only Google Drive sync (save/restore/list/delete `manifest.json`, `data.kwsparse.gz`, optional `session.kwsnap`) directly from browser JS using an in-memory access token.
- Portable local export/import (`.kwsparse.gz` and framed `.kwprofile`) so users can also back up offline without Google.
- Guaranteed compatibility fallback: never fail boot or lose files when a snapshot doesn't match the current kernel/CPU/distro/devices/disk.
- `ProfileStorage` seam so another backend (e.g. Cloudflare R2) can replace or sit beside Drive later without rewriting `boot.ts` or `Settings.tsx`.
- Zero data loss or destructive migration for existing single-user data (`kwdisk:kwdata-v1`, `kwdisk/kwdata-v1`, `kwsnap:session-v2`, `kw.settings`, `kw.tailscale`).

### Non-Goals
- No live 9p Google Drive mount (`/mnt/drive`) in v1 (explicitly dropped to stay simple and inside the 5,000 req/day free API quota).
- No backend database (Postgres/Redis/SQLite), no Cloudflare R2 implementation, and no server-side file proxying.
- No changes to the Linux kernel, `kwemu`, `include/kw_emu.h`, or `KW_ABI_VERSION`.
- No Android/unandroid integration or PWA install prompt changes in this plan (deferred by user).
- No cross-CPU or cross-kernel live RAM migration, and no cross-`diskName` snapshot cloning in v1.
- No automatic merging of two different users' ext4 disks.
- No streaming `.kwsparse.gz` codec yet (follows existing in-memory export/import contract).

### Anti-Goals (Failure Conditions)
- Never put Google OAuth `client_secret`, `refresh_token`, or `access_token` inside `localStorage`, the Linux VM, `/etc`, or exported `.kwprofile` / `manifest.json` files.
- Never put `kw.tailscale` private keys or auth keys inside exported backups or Drive.
- Never clear, overwrite, or reseed `kwdisk:kwdata-v1` or `kwdisk/kwdata-v1` implicitly.
- Never bypass `uid`/`gen` checks when restoring a VM snapshot (would corrupt ext4).
- Never let `reset.html` wipe `kw.profiles` / `kw.p.*` when keeping persistent data disks.
- Never use `window.opener` OAuth popups (blocked by `COOP: same-origin` in `web/vite.config.ts`).

## Architectural Calls Made (User Can Override)

1. **Google Drive location (`drive.appdata`, hidden `appDataFolder`):** safer against accidental user deletion and keeps Drive clutter-free; still non-sensitive (no Google restricted-scope audit). Scopes requested: `openid email profile https://www.googleapis.com/auth/drive.appdata`. *(Switching later to visible `drive.file` under `MyDrive/unkernel/` only changes `drive-backup.ts` + scope string.)*
2. **Optional login (`Continue with Google` + `Continue locally`):** never locks out offline/local users or breaks existing browser tests (`?profile=`, direct local boot).
3. **Stateless encrypted refresh cookie:** AES-256-GCM encrypted payload `{ refreshToken, sub, email, name, picture, iat }` in an `HttpOnly; Secure; SameSite=Lax; Path=/` cookie (`kw_auth`). Uses `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`, and `SESSION_COOKIE_SECRET` env vars. When those env vars are unset (local dev or unconfigured host), `/api/auth/google/status` reports `{ configured: false }` and `LoginGate` cleanly hides/disables Google login and boots locally.
4. **Cross-profile `.kwprofile` snapshot restore:** Live VM snapshot restore only applies when importing/restoring back into the **exact same `diskName`**, using atomic `{ preserveIdentity: { uid, gen } }` in `importDataDisk()`. Importing as a **new profile** always imports the portable `/data` disk (fresh `uid`/`gen`) + manifest `settings` and skips the live snapshot.
5. **Exporting active profile with snapshot:** While running, `KW.suspend({ hold: true })` pauses the kernel at its snapshot point so disk export runs via `vm.exportDisk(0)` without a separate `sync()`, packs `.kwprofile` / Drive upload, then calls `continueHeld()`.
6. **Settings scoping:** `kw.settings` / `kw.p.<id>.settings` and `kw.tailscale` / `kw.p.<id>.tailscale` are per-profile (`"default"` keeps legacy keys). `theme`, `font`, `profiles`, `bt-address`, `bt-adapter`, and `bt-uuids` stay global.
7. **Fallback behavior on boot:** Plain loads keep `offerResumeCpus()` auto-reload onto the snapshot's CPU count when allowed. When blocked or when `kernelUrl`, `distro`, `devices`, or disk `uid`/`gen` mismatch on a plain load, delete the stale snapshot, toast/log the reason, and boot fresh onto `/data`. Explicit Reboot and temporary URL overrides keep existing keep/ask rules.
8. **Testing hook / bypass for existing E2E:** If the URL has `?local=1` or auth is unconfigured (`configured: false`), or once the user clicks *Continue locally* (remembered per tab in `sessionStorage` key `kw-auth-mode`), `LoginGate` does not block boot.

## Constraints (From Existing Codebase)

- `web/vite.config.ts` registers Nitro handlers explicitly in `nitro({ handlers: [...] })` and sets `COOP: same-origin` + `COEP: require-corp` on `/**`.
- `web/tsconfig.json` enforces `strict`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `noUnusedLocals`, `noUnusedParameters`, `erasableSyntaxOnly`, `verbatimModuleSyntax`, `allowImportingTsExtensions`.
- `js/web/disk.ts` (`openDataDisk`, `dataDiskStore`, `importDataDisk`, `resetDataDisk`, `dataDiskInfo`, `fenceDataDisk`, `clearMovedDataDisk`, `migrateDataDisk`), `js/core/devices.ts` (`DataDiskSpec`), and `web/src/data.ts` (`acquireDiskLock`, `diskLockFreed`) already accept `name` (default `"kwdata"`).
- `js/web/opfs.ts` stores disks at `kwdisk/<name>-<version>/`; `IdbStore` stores them at `kwdisk:<name>-<version>`. Disk names use `"kwdata"` for `"default"` and `"kwdata-u-<id>"` (`id` matches `/^[a-z0-9]{8,16}$/`).
- `decodeSnapshot()` allocates full guest `memoryMiB`; keep snapshots encoded until restore.
- Node 24 built-in `node --test` runs unit tests without extra deps (`web/test/*.test.ts`).
- MIT SPDX header on every new file in `web/` and `js/`.

## Component Map

1. **Auth backend (`web/server/`):**
   - `auth-crypto.ts`: AES-256-GCM cookie seal/unseal, PKCE `code_verifier`/`code_challenge` (S256), CSRF `state`, cookie header parsing/building, env config reader.
   - `auth-google.ts`: Nitro handler for `/api/auth/google/**` (`status`, `start`, `callback`, `token`, `logout`).
   - `web/vite.config.ts`: register `/api/auth/google/**` handler and `cache-control: no-store` route rule for `/api/auth/**`.
2. **Profiles & scoped keys (`web/src/profiles.ts`):**
   - Profile registry in `localStorage` (`kw.profiles`), default profile invariant, active profile resolution (`?profile=<id>` > `activeId` > `"default"`), key helpers for `settings` and `tailscale`.
   - `web/src/config.ts` & `web/src/tailscale.ts`: read/write via profile-scoped key helpers.
   - `web/public/reset.html`: preserve `kw.profiles` + `kw.p.*` and all `kwdisk:kwdata*` / `kwdisk/kwdata*` when wipe-disk is unchecked; delete all `kwsnap:*` and `kwdisk:kwdata*` / `kwdisk/kwdata*` when checked.
3. **Per-profile disk & atomic identity (`js/web/disk.ts`, `web/src/data.ts`, `web/src/data-worker.ts`):**
   - Thread optional `name` through `data.ts` and `data-worker.ts` (plus an OPFS export job for inactive profiles).
   - Add optional `preserveIdentity?: { uid: string; gen: number }` to `importDataDisk()` (IDB & OPFS), applied atomically during format/seed so matching-profile `.kwprofile` snapshot restores stay ext4-safe.
4. **Per-profile snapshot store & compatibility (`web/src/session.ts`):**
   - DB name `"kwsnap:session-v2"` for `"default"`, `"kwsnap:session-<profileId>-v2"` for other profiles; optional `profileId` param on all functions.
   - `sessionMismatch()` returns structured `{ reason, kind: "kernel" | "cpu" | "distro" | "device" | "disk" } | null`.
5. **Portable archive & storage seam (`web/src/archive.ts`, `web/src/profile-storage.ts`):**
   - `.kwprofile` binary envelope (`KWPROF01` + u32 manifest len + JSON manifest + u64 disk len + `.kwsparse.gz` + optional u64 snap len + encoded snapshot).
   - `ProfileStorage` interface + `LocalBrowserStorage`.
6. **Google Drive backup client (`web/src/auth-client.ts`, `web/src/drive-backup.ts`):**
   - `auth-client.ts`: browser wrapper for `/api/auth/google/*`, keeping `access_token` strictly in module memory with single-flight refresh on expiry/401.
   - `drive-backup.ts`: `GoogleDriveBackupClient` speaking Drive REST v3 (`spaces=appDataFolder`, multipart upload/resumable upload for large blobs, list/download/delete per profile folder or `appProperties` metadata tag `{ profileId, kind }`).
   - *(Using `appProperties` avoids creating fragile nested folder trees inside `appDataFolder`, where folders can be flat!)*
7. **Pre-boot login gate (`web/src/components/LoginGate.tsx`, `web/src/main.tsx`):**
   - Runs after `preflight()`, before `import("./boot.ts")`.
   - Handles unconfigured auth, signed-out state (*Continue with Google* / *Continue locally*), signed-in state (account badge, Drive backup list, *Restore & Start* / *Start Fresh* / *Sign out*), and hands off a pending Drive restore choice to `boot.ts` via `KW`.
8. **Boot & runtime integration (`web/src/boot.ts`, `web/src/ui.ts`, `web/src/kw.ts`):**
   - Profile-scoped disk name, lock, snapshot, `kw-resume` (`profileId` check).
   - `fallback-boot` in `offerResumeCpus()` / `offerResume()` (clears stale snapshot, toasts, boots fresh onto `/data`).
   - Held export for active profile `.kwprofile` / Drive sync.
   - Apply pending Drive restore on boot before opening the VM.
9. **Settings UI (`web/src/components/Settings.tsx`):**
   - Profiles section (list, switch, new, rename, delete, open in new tab).
   - Backup & Drive section (account status, Sign in / Sign out, Save to Drive, Restore from Drive, Export/Import local `.kwsparse.gz` or `.kwprofile`).
