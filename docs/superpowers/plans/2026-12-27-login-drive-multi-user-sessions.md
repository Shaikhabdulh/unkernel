# Login Page, Google Drive Backup & Multi-User Profiles Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a pre-boot login screen with stateless Google OAuth 2.0 + PKCE, multi-user local profiles (isolated `/data` disks, snapshots, and settings), backup-only Google Drive sync (`appDataFolder`), portable `.kwsparse.gz` / `.kwprofile` export/import, and compatibility-safe VM snapshot fallback.

**Architecture:** `web/server/` (Nitro) gains a stateless AES-256-GCM encrypted cookie auth layer with 4+1 Google OAuth routes (no DB, no file proxying). Browser storage keys (`kwdisk`, `kwsnap`, `kw.settings`, `kw.tailscale`) become profile-scoped while `"default"` keeps every legacy key untouched. A pre-boot `<LoginGate />` runs between `preflight()` and `boot.ts`, letting users sign in with Google to restore/sync portable backups (`manifest.json` + `data.kwsparse.gz` + optional `session.kwsnap`) from Drive `appDataFolder`, or continue locally at zero setup cost.

**Tech Stack:** TypeScript 7, React 19, Vite 8, Nitro 3 (`nitro/vite`), Tailwind 4, Web Crypto + Node `node:crypto`, Google OAuth 2.0 (PKCE) & Drive REST v3 (`appDataFolder`), Node 24 built-in `node --test`.

**Spec:** [docs/superpowers/specs/2026-12-27-multi-user-sessions-design.md](../../specs/2026-12-27-multi-user-sessions-design.md)

## Global Constraints

- Zero changes to the Linux kernel, `kwemu`, `include/kw_emu.h`, or `KW_ABI_VERSION`.
- Zero new npm dependencies; use Web Crypto / `node:crypto` / `fetch` / `node --test`.
- Every new file in `web/` and `js/` starts with `// SPDX-License-Identifier: MIT` and `// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>` (or HTML/comment equivalent).
- `web/tsconfig.json` strict rules apply: `erasableSyntaxOnly` (no TS enums or parameter properties), `verbatimModuleSyntax` (`import type`), `allowImportingTsExtensions` (`.ts`/`.tsx`), `noUncheckedIndexedAccess`, `noUnusedLocals`, `noUnusedParameters`.
- Never clear, overwrite, or reseed `kwdisk:kwdata-v1` or `kwdisk/kwdata-v1` implicitly.
- Never store Google `client_secret`, `refresh_token`, or `access_token` in `localStorage`, the Linux VM, `/etc`, snapshots, or exported manifests.
- Never include `kw.tailscale` private keys or auth keys in exported archives or Drive backups.
- Never use `window.opener` OAuth popups (`web/vite.config.ts` enforces `cross-origin-opener-policy: same-origin`); always use full-page redirect OAuth.
- Do not modify `web/test/` existing assertions unless needed for new behavior; do not run browser tests unless asked.
- Verify with `pnpm typecheck:web` and `node --test` on the relevant test files after each task.

## Review Focus

1. **Corrupted, tampered, or rotated `kw_auth` cookie / wrong `SESSION_COOKIE_SECRET`:** `unsealCookie()` must return `null` (never throw 500 or leak secret details), and `/api/auth/google/token` must clear the bad cookie and respond `401`. (Tested in Task 1.)
2. **OAuth callback CSRF mismatch or missing PKCE cookie:** `/api/auth/google/callback` must reject mismatched/missing `state` with `400` and clear the transient `kw_oauth_tx` cookie without calling Google's token endpoint. (Tested in Task 1.)
3. **Importing or restoring a `.kwprofile` whose snapshot belongs to a different `diskName` or incompatible machine:** importing as a new profile must keep the `/data` disk and manifest `settings` while skipping the snapshot; booting with an incompatible snapshot must delete the stale snapshot and boot fresh onto `/data` with a clear notice. (Tested in Tasks 4 & 5.)
4. **Corrupted/truncated `.kwprofile` or oversized manifest length header:** `decodeKwProfile()` must reject cleanly with a descriptive error before touching any disk or snapshot store. (Tested in Task 5.)
5. **Drive API `401` (expired access token) or `403`/`429` quota error during backup/restore:** `drive-backup.ts` must refresh the in-memory token once on `401` (single-flight) and surface clear non-destructive errors on `403`/`429`/network failure without clearing local `/data` or the remote backup. (Tested in Task 6.)

---

### Task 1: Stateless Google OAuth 2.0 + PKCE backend (`web/server/`)

**Files:**
- Create: `web/server/auth-crypto.ts`
- Create: `web/server/auth-google.ts`
- Modify: `web/vite.config.ts:266-297`
- Test: `web/test/auth-crypto.test.ts`

**Interfaces:**
- Produces (`web/server/auth-crypto.ts`):
  - `export interface AuthEnv { clientId: string; clientSecret: string; redirectUri: string; cookieSecret: Buffer }`
  - `export interface AuthSession { refreshToken: string; sub: string; email: string; name: string; picture?: string; iat: number }`
  - `export interface OAuthTx { state: string; verifier: string; returnTo: string; iat: number }`
  - `export function readAuthEnv(env?: Record<string, string | undefined>): AuthEnv | null` (returns `null` unless all 4 vars are present and `SESSION_COOKIE_SECRET` decodes to 32 bytes from base64url/hex/64-hex)
  - `export function createPkcePair(): { verifier: string; challenge: string }` (S256, base64url)
  - `export function createState(): string` (32 random bytes, base64url)
  - `export function sealCookie(payload: object, secret: Buffer): string` (AES-256-GCM: `v1.<iv>.<tag>.<ciphertext>` base64url)
  - `export function unsealCookie<T>(token: string | undefined, secret: Buffer): T | null`
  - `export function parseCookies(header: string | null): Record<string, string>`
  - `export function formatSetCookie(name: string, value: string, opts: { maxAge: number; secure: boolean; httpOnly?: boolean; sameSite?: "Lax" | "Strict"; path?: string }): string`
  - `export function safeReturnTo(raw: string | null | undefined): string` (only relative paths starting with `/` and not `//`, else `"/"`)
- Produces (`web/server/auth-google.ts`):
  - Default Nitro handler serving:
    - `GET /api/auth/google/status` → `{ configured: boolean, signedIn: boolean, user?: { sub, email, name, picture } }`
    - `GET /api/auth/google/start?returnTo=/` → sets `kw_oauth_tx` (`HttpOnly; SameSite=Lax; maxAge=600`), `302` to Google auth URL with `scope=openid email profile https://www.googleapis.com/auth/drive.appdata`, `access_type=offline`, `prompt=consent`, `code_challenge_method=S256`
    - `GET /api/auth/google/callback` → validates `kw_oauth_tx` + `state` (400 on mismatch), exchanges `code` + `verifier` + `clientSecret`, fetches `userinfo`, sets `kw_auth` cookie (`maxAge=30d`, `HttpOnly; SameSite=Lax; Secure` when HTTPS), clears `kw_oauth_tx`, `302` to `returnTo`
    - `POST /api/auth/google/token` → unseals `kw_auth`, calls Google token endpoint with `grant_type=refresh_token`, returns `{ accessToken, expiresIn, user }` (if `400`/`401` `invalid_grant` or bad cookie, clears `kw_auth` and returns `401`)
    - `POST /api/auth/google/logout` → clears `kw_auth`, best-effort revokes refresh token with Google, returns `{ ok: true }`

- [ ] **Step 1: Write failing unit tests in `web/test/auth-crypto.test.ts`**

Test assertions:
- `sealCookie` / `unsealCookie` round-trips `AuthSession` and rejects tampered ciphertext, tampered tag, wrong version prefix, truncated string, or wrong 32-byte secret (returns `null`, never throws).
- `createPkcePair` produces 43+ char base64url `verifier` and `challenge === base64url(sha256(verifier))`.
- `readAuthEnv` returns `null` when any var is missing or `SESSION_COOKIE_SECRET` is not 32 bytes; parses 64-char hex and 43-char base64url into 32-byte `Buffer`.
- `parseCookies` handles empty, multiple, `=` inside values, whitespace.
- `safeReturnTo` accepts `"/"`, `"/?distro=alpine"`, rejects `"https://evil.com"`, `"//evil.com"`, `""`, `null`.
- Callback CSRF handler test (using an exported `handleGoogleAuth(req, env, fetchImpl)` helper inside `auth-google.ts`): missing/mismatched `state` returns HTTP `400`, clears `kw_oauth_tx`, and asserts `fetchImpl` was called `0` times; `POST /token` with a corrupted `kw_auth` cookie returns `401` and clears `kw_auth`.

- [ ] **Step 2: Run test to verify it fails**

Run: `node --test web/test/auth-crypto.test.ts`
Expected: FAIL (cannot find `../server/auth-crypto.ts`).

- [ ] **Step 3: Implement `web/server/auth-crypto.ts` and `web/server/auth-google.ts`**

Export pure `handleGoogleAuth(req: Request, env: AuthEnv | null, fetchImpl?: typeof fetch): Promise<Response>` from `auth-google.ts` so tests run directly without starting Nitro, and wrap it in `defineHandler((event) => handleGoogleAuth(event.req, readAuthEnv(process.env)))` matching `web/server/vm.ts`. Detect `secure` cookie flag from `new URL(req.url).protocol === "https:"` or `x-forwarded-proto === "https"` so `http://localhost` works in dev and HTTPS enforces `Secure`. Note: in Google OAuth token response, if `refresh_token` is omitted on re-auth, fall back to any existing valid `kw_auth` session's `refreshToken`; if neither exists, redirect with `/?auth_error=no_refresh_token`.

- [ ] **Step 4: Register handler and `no-store` rule in `web/vite.config.ts`**

Add `{ route: "/api/auth/google/**", handler: "./server/auth-google.ts" }` to `nitro.handlers` and `"/api/auth/**": { headers: { "cache-control": "no-store" } }` to `nitro.routeRules`.

- [ ] **Step 5: Run tests and typecheck**

Run: `node --test web/test/auth-crypto.test.ts` and `pnpm typecheck:web`
Expected: PASS, 0 TS errors.

- [ ] **Step 6: Commit**

```bash
git add web/server/auth-crypto.ts web/server/auth-google.ts web/vite.config.ts web/test/auth-crypto.test.ts
git commit -m "web: add stateless Google OAuth PKCE backend routes"
```

---

### Task 2: Multi-user profile registry & scoped storage keys

**Files:**
- Create: `web/src/profiles.ts`
- Modify: `web/src/config.ts:305-345`
- Modify: `web/src/tailscale.ts:55-120`
- Modify: `web/public/reset.html`
- Test: `web/test/profiles.test.ts`

**Interfaces:**
- Produces (`web/src/profiles.ts`):
  - `export const SETTING_NAMES: readonly string[]` (moved here from `config.ts`, which imports `virtual:unkernel-kernel` and cannot be imported under `node --test`; `config.ts` re-exports it!)
  - `export const PROFILES_KEY = "kw.profiles";`
  - `export const DEFAULT_PROFILE_ID = "default";`
  - `export const DEFAULT_DISK_NAME = "kwdata";`
  - `export interface ProfileRecord { id: string; name: string; diskName: string; createdAt: number; lastUsedAt: number }`
  - `export interface ProfileRegistry { activeId: string; profiles: ProfileRecord[] }`
  - `export function diskNameForProfile(id: string): string` (`"kwdata"` for `"default"`, else `` `kwdata-u-${id}` ``)
  - `export function settingsKeyForProfile(id: string): string` (`"kw.settings"` for `"default"`, else `` `kw.p.${id}.settings` ``)
  - `export function tailscaleKeyForProfile(id: string): string` (`"kw.tailscale"` for `"default"`, else `` `kw.p.${id}.tailscale` ``)
  - `export function isValidProfileId(id: string): boolean` (`id === "default" || /^[a-z0-9]{8,16}$/.test(id)`)
  - `export function loadRegistry(storage?: Pick<Storage, "getItem"> | null): ProfileRegistry` (always ensures `"default"` exists with `diskName: "kwdata"`)
  - `export function saveRegistry(reg: ProfileRegistry, storage?: Pick<Storage, "setItem"> | null): boolean`
  - `export function resolveActiveProfile(search: string, storage?: Pick<Storage, "getItem"> | null): { profile: ProfileRecord; warning?: string }` (`?profile=<id>` wins if valid and present; unknown id warns and falls back to `activeId` / `"default"`)
  - `export function createProfileRecord(name: string, idGen?: () => string, now?: number): ProfileRecord` (generates 12-char `[a-z0-9]` id using `crypto.getRandomValues` — works on insecure HTTP too)
  - `export function activeProfileId(): string` (memoized/read from `location.search` + `localStorage`)
  - `export function deleteProfileLocalKeys(id: string, storage?: Pick<Storage, "removeItem"> | null): void` (no-op for `"default"`; removes `kw.p.<id>.settings` and `kw.p.<id>.tailscale`)
  - `export function shouldPreserveLocalKeyOnReset(key: string, wipeDisk: boolean): boolean` (when `!wipeDisk`, returns `true` for `PROFILES_KEY` and `/^kw\.p\.[a-z0-9]{8,16}\.(settings|tailscale)$/`)

- [ ] **Step 1: Write failing tests in `web/test/profiles.test.ts`**

Use a small in-memory `Map`-backed `Storage` fake (no DOM):
- Empty/corrupt storage returns `{ activeId: "default", profiles: [{ id: "default", name: "Default", diskName: "kwdata", ... }] }`.
- `diskNameForProfile("default") === "kwdata"`, `diskNameForProfile("ab12cd34") === "kwdata-u-ab12cd34"`.
- `settingsKeyForProfile` / `tailscaleKeyForProfile` preserve legacy keys for `"default"` and isolate non-default profiles.
- `resolveActiveProfile("?profile=ab12cd34")` returns that profile when registered; `resolveActiveProfile("?profile=missing")` returns `"default"` with a warning string and does not add a profile.
- `deleteProfileLocalKeys("default")` does not remove `kw.settings` or `kw.tailscale`; `deleteProfileLocalKeys("ab12cd34")` removes only `kw.p.ab12cd34.settings` and `kw.p.ab12cd34.tailscale`.
- `shouldPreserveLocalKeyOnReset`: preserves `kw.profiles` and `kw.p.ab12cd34.settings` when `wipeDisk === false`; returns `false` when `wipeDisk === true`; returns `false` for `kw.font` / `kw.theme`.

- [ ] **Step 2: Run test to verify it fails**

Run: `node --test web/test/profiles.test.ts`
Expected: FAIL (module not found).

- [ ] **Step 3: Implement `web/src/profiles.ts`**

Zero DOM dependency in pure helpers; guard `typeof localStorage !== "undefined"` and `typeof location !== "undefined"` in `activeProfileId()`.

- [ ] **Step 4: Wire `web/src/config.ts`, `web/src/tailscale.ts`, and `web/public/reset.html`**

- `config.ts`: re-export `SETTING_NAMES` from `./profiles.ts`; `loadSettings(profileId = activeProfileId())` and `saveSettings(s, profileId = activeProfileId())` read/write `settingsKeyForProfile(profileId)`.
- `tailscale.ts`: `readSaved()` and `writeSaved()` read/write `tailscaleKeyForProfile(activeProfileId())`.
- `reset.html`: match all `kwdisk:kwdata*` IDB databases and all OPFS `kwdisk/kwdata*` directories (not just `kwdata-v1`); when `wipeDisk` is unchecked, keep `kw.profiles` and `kw.p.<id>.(settings|tailscale)` keys instead of calling blind `localStorage.clear()`, and still delete all `kwsnap:*` databases.

- [ ] **Step 5: Run tests and typecheck**

Run: `node --test web/test/profiles.test.ts` and `pnpm typecheck:web`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add web/src/profiles.ts web/src/config.ts web/src/tailscale.ts web/public/reset.html web/test/profiles.test.ts
git commit -m "web: add multi-user profile registry and scoped storage keys"
```

---

### Task 3: Per-profile data disk naming, worker export job & atomic `preserveIdentity`

**Files:**
- Modify: `js/web/disk.ts:527-670` (add optional `preserveIdentity?: { uid: string; gen: number }` to `importDataDisk` for both IDB and OPFS)
- Modify: `web/src/data.ts:150-226`
- Modify: `web/src/data-worker.ts:1-43`
- Test: `test/block.test.ts` (append test for `preserveIdentity` with a fake `OpfsDiskDir` or `IdbStore` helper) — or new `test/data-disk-identity.test.ts`

**Interfaces:**
- Modifies `js/web/disk.ts`:
  - `importDataDisk(bytes: Uint8Array | ArrayBuffer, opts?: DataDiskNameOptions & { size?: number; log?: (m: string) => void; backend?: "idb" | "opfs"; waitMs?: number; dir?: OpfsDiskDir; preserveIdentity?: { uid: string; gen: number } }): Promise<{ size: number; blocks: number; uid: string; gen: number }>`
  - *(Verify existing callers ignoring extra returned fields stay 100% compatible.)*
- Modifies `web/src/data.ts`:
  - `attachDataDisk({ ..., name?: string })` (defaults to `DATA_DISK_NAME`)
  - `dataStores(name?: string)`
  - `resetOpfsDataDisk(name?: string)`
  - `downloadKwsparse(parts, blocks, label?: string)` (uses sanitized profile label in filename, defaulting to `"kwdata"`)
- Modifies `web/src/data-worker.ts`:
  - `export type DataJob = { op: "migrate"; name?: string } | { op: "import"; name?: string; bytes: Uint8Array; preserveIdentity?: { uid: string; gen: number } } | { op: "clear-moved"; name?: string } | { op: "export"; name?: string; backend: "idb" | "opfs" };`
  - `"export"` reads blocks from the named disk (IDB or OPFS, requiring the kernel worker not to hold it open) and returns `{ size, blocks, parts, uid, gen }` via `done`.

- [ ] **Step 1: Inspect `importDataDisk` and `OpfsDisk.format` in `js/web/disk.ts` & `js/core/opfs-disk.ts` for exact seed/format lines**

Locate where `uid` and `gen` are written on IDB import and OPFS format so `preserveIdentity` is written atomically inside the single IDB transaction / before the OPFS `complete` header (no separate second write).

- [ ] **Step 2: Write failing test in `test/data-disk-identity.test.ts`**

Test assertions:
- Calling `importDataDisk(kwsparseBytes, { backend: "opfs", dir: fakeDir, name: "kwdata-u-abc12345", preserveIdentity: { uid: "deadbeef01", gen: 7 } })` writes header with `uid === "deadbeef01"`, `gen === 7`, `complete === true`, and returns `{ uid: "deadbeef01", gen: 7 }`.
- Omitting `preserveIdentity` generates a fresh random `uid` and `gen === 0`.
- `OpfsDisk.open` on `fakeDir` reports `snapshotState().gen === 7` and `identity` containing `uid=deadbeef01`.

- [ ] **Step 3: Run test to verify it fails**

Run: `node --test test/data-disk-identity.test.ts`
Expected: FAIL.

- [ ] **Step 4: Implement `preserveIdentity` in `js/web/disk.ts`, thread `name` in `web/src/data.ts`, and add `name` + `"export"` job in `web/src/data-worker.ts`**

- [ ] **Step 5: Run tests and typecheck**

Run: `node --test test/data-disk-identity.test.ts test/block.test.ts test/opfs-disk.test.ts`, `pnpm typecheck`, and `pnpm typecheck:web`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add js/web/disk.ts web/src/data.ts web/src/data-worker.ts test/data-disk-identity.test.ts
git commit -m "web: support per-profile data disks and atomic import identity"
```

---

### Task 4: Per-profile snapshot store & structured compatibility check

**Files:**
- Create: `web/src/session-compat.ts` (pure helpers with zero `virtual:` / `sdk.ts` imports so `node --test` runs directly)
- Modify: `web/src/session.ts` (re-export from `session-compat.ts` and switch all IDB helpers to `sessionDbName(profileId)`)
- Test: `web/test/session-compat.test.ts`

**Interfaces:**
- Produces (`web/src/session-compat.ts`, re-exported by `web/src/session.ts`):
  - `export type MismatchKind = "kernel" | "cpu" | "distro" | "device" | "disk";`
  - `export interface SessionMismatch { kind: MismatchKind; reason: string }`
  - `export function sessionDbName(profileId?: string): string` (`"kwsnap:session-v2"` for `undefined` or `"default"`, else `` `kwsnap:session-${profileId}-v2` ``)
  - `export function sessionMismatchDetail(m: SessionMeta, kernelUrl: string | null, devices: SessionDevices, distro: { name: string; url: string } | null): SessionMismatch | null`
  - `export function sessionMismatch(...): string | null` (thin wrapper returning `sessionMismatchDetail(...)?.reason ?? null`)
  - Move `SessionMeta`, `SessionDevices`, and `sessionCpus` types/helper here so `session-compat.ts` and `archive.ts` never import `sdk.ts` (`virtual:unkernel-kernel`).
- Produces (`web/src/session.ts`):
  - `export function sessionInfo(profileId?: string): Promise<SessionMeta | null>`
  - `export function loadSession(profileId?: string): Promise<KernelSnapshot>`
  - `export function loadSessionRaw(profileId?: string): Promise<{ meta: SessionMeta; bytes: Uint8Array } | null>` (keeps snapshot encoded — never calls `decodeSnapshot()` — for exports/backups!)
  - `export function saveSession(snap: KernelSnapshot, meta: ..., signal?: AbortSignal, profileId?: string): Promise<number>`
  - `export function saveSessionRaw(bytes: Uint8Array, meta: SessionMeta, profileId?: string): Promise<void>` (writes already-encoded `.kwprofile` / Drive snapshot bytes atomically without decoding into full `memoryMiB`)
  - `export function clearSession(saved?: number, profileId?: string): Promise<void>`
  - `export function deleteSessionDb(profileId: string): Promise<void>`

- [ ] **Step 1: Write failing tests in `web/test/session-compat.test.ts`**

Import from `../src/session-compat.ts` and assert:
- `sessionDbName()` and `sessionDbName("default")` return `"kwsnap:session-v2"`; `sessionDbName("ab12cd34")` returns `"kwsnap:session-ab12cd34-v2"`.
- `sessionMismatchDetail()` returns `{ kind: "kernel", reason: ... }` on `kernelUrl` mismatch, `{ kind: "distro", reason: ... }` on distro name or build URL mismatch, `{ kind: "device", reason: ... }` on any `SessionDevices` flag difference, and `null` when all match.

- [ ] **Step 2: Run test to verify it fails**

Run: `node --test web/test/session-compat.test.ts`
Expected: FAIL.

- [ ] **Step 3: Implement `web/src/session-compat.ts` and update `web/src/session.ts`**

Move `SessionMeta`, `SessionDevices`, `sessionCpus`, `sessionDbName`, `sessionMismatchDetail`, and `sessionMismatch` into pure `web/src/session-compat.ts` (importing only types from `../../js/core/snapshot.ts` / `../../js/core/block.ts`). Re-export them from `web/src/session.ts`. Only run `dropOldDbs()` for `"default"` (`kwsnap:session-v1`), never deleting other profiles' databases.

- [ ] **Step 4: Run tests and typecheck**

Run: `node --test web/test/session-compat.test.ts` and `pnpm typecheck:web`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add web/src/session-compat.ts web/src/session.ts web/test/session-compat.test.ts
git commit -m "web: scope snapshot store per profile with structured mismatch reasons"
```

---

### Task 5: Portable `.kwprofile` archive codec & `ProfileStorage` seam

**Files:**
- Create: `web/src/archive.ts`
- Create: `web/src/profile-storage.ts`
- Test: `web/test/archive.test.ts`

**Interfaces:**
- Produces (`web/src/archive.ts`):
  - `export const KWPROFILE_MAGIC = "KWPROF01";`
  - `export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;`
  - `export interface ProfileManifest { version: 1; profileId: string; name: string; diskName: string; distro: string | null; distroUrl: string | null; exportedAt: number; settings: Record<string, string>; hasDisk: boolean; diskUid?: string; diskGen?: number; session: Omit<SessionMeta, "fingerprint"> | null }` (uses `import type { SessionMeta } from "./session-compat.ts"` and never imports `./sdk.ts` or `./config.ts`)
  - `export interface DecodedKwProfile { manifest: ProfileManifest; disk: Uint8Array | null; snapshot: Uint8Array | null }`
  - `export function encodeKwProfile(manifest: ProfileManifest, disk: Uint8Array | null, snapshot?: Uint8Array | null): Uint8Array`
  - `export function decodeKwProfile(bytes: Uint8Array): DecodedKwProfile` (validates magic, version `1`, `manifestLen <= MAX_MANIFEST_BYTES`, exact byte-length sum, JSON shape, refuses `tailscale` keys inside `settings` by stripping them)
  - `export function isKwProfileBytes(bytes: Uint8Array): boolean`
  - `export function sanitizeManifestSettings(settings: Record<string, string>): Record<string, string>` (imports `SETTING_NAMES` from `./profiles.ts` — never `./config.ts` — drops unknown keys and drops `tsserverkey` / anything Tailscale secret-like, keeping only non-secret options)
- Produces (`web/src/profile-storage.ts`):
  - `export interface ImportResult { profile: ProfileRecord; restoredDisk: boolean; restoredSnapshot: boolean; snapshotSkipReason?: string }`
  - `export interface ProfileStorage { list(): Promise<ProfileRecord[]>; getActiveId(): string; setActiveId(id: string): void; create(name: string): Promise<ProfileRecord>; rename(id: string, name: string): Promise<ProfileRecord>; remove(id: string): Promise<void>; exportArchive(id: string, opts?: { includeSnapshot?: boolean }): Promise<Blob>; importArchive(file: Blob, opts?: { targetProfileId?: string; name?: string }): Promise<ImportResult> }`
  - `export function planArchiveImport(manifest: ProfileManifest, targetDiskName: string, hasSnapshot: boolean): { restoreSnapshot: boolean; preserveIdentity?: { uid: string; gen: number }; snapshotSkipReason?: string }`
  - `export function createLocalBrowserStorage(deps: LocalStorageDeps): ProfileStorage` (dependency-injected for clean tests; wires lock check, `resetDataDisk`, `deleteSessionDb`, `deleteProfileLocalKeys`, `importDataDisk`, `saveSessionRaw`)

- [ ] **Step 1: Write failing tests in `web/test/archive.test.ts`**

Test assertions:
- Round-trip `encodeKwProfile` / `decodeKwProfile` with (a) disk + snapshot, (b) disk only, (c) empty manifest (`disk: null, snapshot: null`).
- Rejects bad magic, version `2`, `manifestLen > MAX_MANIFEST_BYTES`, truncated buffer, trailing garbage bytes, invalid JSON.
- `sanitizeManifestSettings` strips unknown keys and keeps safe keys (`distro`, `mem`, `cpus`, `net`, `wisp`, `display`, etc.).
- `planArchiveImport`:
  - Matching `diskName` + valid `diskUid`/`diskGen` + `hasSnapshot: true` → `{ restoreSnapshot: true, preserveIdentity: { uid, gen } }`.
  - Different `diskName` (importing as a new profile) → `{ restoreSnapshot: false, snapshotSkipReason: /different disk identity/ }`.
  - Missing `diskUid`/`diskGen` with `hasSnapshot: true` → `{ restoreSnapshot: false, snapshotSkipReason: /missing disk identity/ }`.

- [ ] **Step 2: Run test to verify it fails**

Run: `node --test web/test/archive.test.ts`
Expected: FAIL.

- [ ] **Step 3: Implement `web/src/archive.ts` and `web/src/profile-storage.ts`**

Envelope format: `[8B "KWPROF01"][4B u32 LE manifestLen][manifest UTF-8][8B u64 LE diskLen][disk bytes][8B u64 LE snapLen][snap bytes]`. Use `BigInt` / `DataView.getBigUint64` for lengths and check safe integer bounds. `createLocalBrowserStorage().remove(id)` refuses `"default"` and refuses any profile whose Web Lock is held by another tab.

- [ ] **Step 4: Run tests and typecheck**

Run: `node --test web/test/archive.test.ts` and `pnpm typecheck:web`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add web/src/archive.ts web/src/profile-storage.ts web/test/archive.test.ts
git commit -m "web: add portable kwprofile archive codec and ProfileStorage seam"
```

---

### Task 6: Browser auth client & Google Drive backup-only client

**Files:**
- Create: `web/src/auth-client.ts`
- Create: `web/src/drive-backup.ts`
- Test: `web/test/drive-backup.test.ts`

**Interfaces:**
- Produces (`web/src/auth-client.ts`):
  - `export interface AuthUser { sub: string; email: string; name: string; picture?: string }`
  - `export interface AuthStatus { configured: boolean; signedIn: boolean; user?: AuthUser }`
  - `export function fetchAuthStatus(): Promise<AuthStatus>`
  - `export function getAccessToken(opts?: { forceRefresh?: boolean }): Promise<{ accessToken: string; user: AuthUser }>` (strictly in module RAM; single-flight promise dedupe; refreshes when within 60 s of expiry or `forceRefresh: true`)
  - `export function startGoogleLogin(returnTo?: string): void` (sets `location.assign("/api/auth/google/start?returnTo=...")`)
  - `export function logoutGoogle(): Promise<void>` (POST `/api/auth/google/logout`, clears in-memory token)
  - `export function clearAccessToken(): void`
- Produces (`web/src/drive-backup.ts`):
  - `export interface DriveBackupSummary { profileId: string; name: string; exportedAt: number; diskBytes: number; snapshotBytes: number; distro: string | null; manifestFileId: string; diskFileId: string; snapshotFileId?: string }`
  - `export class DriveApiError extends Error { readonly status: number; readonly quota: boolean }`
  - `export class GoogleDriveBackupClient`:
    - Constructor takes `{ getToken: (opts?: { forceRefresh?: boolean }) => Promise<string>; fetchImpl?: typeof fetch }`
    - `listBackups(): Promise<DriveBackupSummary[]>` (single query: `spaces=appDataFolder&q=trashed=false&fields=files(id,name,size,modifiedTime,appProperties)&pageSize=100`, groups by `appProperties.kwProfileId`)
    - `saveBackup(manifest: ProfileManifest, disk: Uint8Array, snapshot?: Uint8Array | null, onProgress?: (step: string) => void): Promise<DriveBackupSummary>` (uploads/replaces `manifest.json`, `data.kwsparse.gz`, and optional `session.kwsnap` tagged with `appProperties: { kwProfileId, kwKind: "manifest" | "disk" | "snapshot" }`; uses Drive resumable upload for payloads > 4 MiB; deletes old remote snapshot if `snapshot` is `null`)
    - `loadBackup(summary: DriveBackupSummary): Promise<DecodedKwProfile>` (downloads manifest, disk, and optional snapshot bytes)
    - `deleteBackup(summary: DriveBackupSummary): Promise<void>`
  - Retries **once** on HTTP `401` by calling `getToken({ forceRefresh: true })`. On `403` (`rateLimitExceeded`/`userRateLimitExceeded`) or `429`, throws `DriveApiError` with `quota: true` and human-readable message.

- [ ] **Step 1: Write failing tests in `web/test/drive-backup.test.ts`**

Use a fake `fetchImpl` and fake `getToken`:
- `listBackups()` groups flat `appDataFolder` files by `kwProfileId` and ignores unrelated files.
- `saveBackup()` uploads manifest + disk (+ snapshot when provided) with `appProperties` and updates existing file IDs via `PATCH` rather than duplicating.
- On `401` response, calls `getToken({ forceRefresh: true })` **once**, retries the request with the new Bearer token, and succeeds.
- On `429` or `403` rate-limit body, throws `DriveApiError` with `quota: true` without invoking any delete calls.
- `loadBackup()` returns `{ manifest, disk, snapshot }` matching uploaded bytes.

- [ ] **Step 2: Run test to verify it fails**

Run: `node --test web/test/drive-backup.test.ts`
Expected: FAIL.

- [ ] **Step 3: Implement `web/src/auth-client.ts` and `web/src/drive-backup.ts`**

Never read or write `localStorage` or `sessionStorage` for access tokens.

- [ ] **Step 4: Run tests and typecheck**

Run: `node --test web/test/drive-backup.test.ts` and `pnpm typecheck:web`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add web/src/auth-client.ts web/src/drive-backup.ts web/test/drive-backup.test.ts
git commit -m "web: add in-memory auth client and Google Drive appDataFolder backup client"
```

---

### Task 7: Pre-boot `<LoginGate />` & `main.tsx` integration

**Files:**
- Create: `web/src/components/LoginGate.tsx`
- Modify: `web/src/main.tsx:100-125`
- Modify: `web/src/kw.ts` (add optional `pendingDriveRestore?: DriveBackupSummary | null`, `authUser?: AuthUser | null`, `authConfigured?: boolean`, `profiles?: ProfileStorage`)

**Interfaces:**
- Produces (`web/src/components/LoginGate.tsx`):
  - `export type LoginChoice = { mode: "local" } | { mode: "google"; user: AuthUser; restore?: DriveBackupSummary };`
  - `export function LoginGate({ status, backups, error, onChoose, onSignIn, onSignOut }: LoginGateProps): JSX.Element`
  - Clean Tailwind card styled like existing `Overlays.tsx` / `AppShell.tsx` (dark/light aware): unkernel title, **Continue with Google** button, **Continue locally** button, and when signed in: user name/email avatar + list of Drive backups (**Restore & Start** / **Start Fresh** / **Sign out**). Also displays `?auth_error=...` message if OAuth returned an error.
- Behavior in `web/src/main.tsx`:
  - After `preflight()` passes:
    - If `cfg` URL has `?local=1`, or `sessionStorage.getItem("kw-auth-mode") === "local"`, skip gate and load `boot.ts` immediately.
    - Call `fetchAuthStatus()`. If `!status.configured`, set `KW.authConfigured = false` and load `boot.ts` immediately (zero friction in unconfigured local dev / CI!).
    - Otherwise render `<LoginGate />` (replacing splash while awaiting choice), list Drive backups automatically when `status.signedIn` (with graceful error state if Drive quota/offline fails, still letting user click *Continue locally*), store chosen `KW.pendingDriveRestore` / `KW.authUser`, record `sessionStorage.setItem("kw-auth-mode", ...)` so subsequent reloads during Reboot/Resume don't re-prompt unnecessarily, then `import("./boot.ts").then(m => m.start())`.

- [ ] **Step 1: Create `web/src/components/LoginGate.tsx`**

Keep it a single focused, easy-to-customize React component (so the user can easily tweak copy, logo, or extra buttons later). Keyboard accessible (`Enter`/`Tab`), mobile-friendly, works at compact widths.

- [ ] **Step 2: Wire `<LoginGate />` in `web/src/main.tsx` and extend `web/src/kw.ts`**

Keep `mount` clean: render `<LoginGate />` into `#root` before `boot.ts`, and render `<App />` right before calling `boot.ts`'s `start()` so `boot.ts` still finds `#term` synchronously.

- [ ] **Step 3: Typecheck & build check**

Run: `pnpm typecheck:web`
Expected: PASS, 0 errors.

- [ ] **Step 4: Commit**

```bash
git add web/src/components/LoginGate.tsx web/src/main.tsx web/src/kw.ts
git commit -m "web: add pre-boot LoginGate for Google sign-in and Drive restore"
```

---

### Task 8: Runtime integration in `web/src/boot.ts`

**Files:**
- Modify: `web/src/boot.ts` (profile-scoped disk/lock/snapshot, `fallback-boot`, held `.kwprofile` export, Drive restore on boot, `KW.profiles`, `KW.backupToDrive`, `KW.restoreFromDrive`)
- Modify: `web/src/ui.ts:30-60` (include `profileId` alongside `RESUME_KEY` so switching profiles never consumes another profile's `kw-resume`)

**Interfaces:**
- Consumes: `profiles.ts` (Task 2), `data.ts`/`data-worker.ts` (Task 3), `session.ts` (Task 4), `archive.ts`/`profile-storage.ts` (Task 5), `auth-client.ts`/`drive-backup.ts` (Task 6), `KW.pendingDriveRestore` (Task 7).
- Exposes on `KW`:
  - `KW.profiles`: `ProfileStorage` instance
  - `KW.backupToDrive?: (opts?: { includeSnapshot?: boolean }) => Promise<DriveBackupSummary>`
  - `KW.restoreFromDrive?: (summary: DriveBackupSummary, opts?: { asNewProfile?: boolean }) => Promise<ImportResult>`

- [ ] **Step 1: Scope `boot.ts` disk name, Web Lock, migration check, and snapshot calls to `activeProfile`**

At the top of `start()`, resolve `const { profile, warning } = resolveActiveProfile(location.search);` (log/toast `warning` if unknown `?profile=`). Pass `profile.diskName` to `acquireDiskLock`, `diskLockFreed`, `attachDataDisk`, `dataSpec`, `dataStores`, `dataDiskInfo`, `fenceDataDisk`, `resetDataDisk`, `resetOpfsDataDisk`, and `runDataJob`; pass `profile.id` to `sessionInfo`, `loadSession`, `saveSession`, and `clearSession`.

- [ ] **Step 2: Apply `KW.pendingDriveRestore` before opening the VM**

If `KW.pendingDriveRestore` is set (from `<LoginGate />`), download it via `GoogleDriveBackupClient.loadBackup()`, import it via `KW.profiles.importArchive()` (preserving `{ uid, gen }` only when `diskName` matches; skipping snapshot with a toast if mismatched/new profile), clear `KW.pendingDriveRestore`, and continue booting onto the restored profile's disk (updating `location` to `?profile=<id>` if a new profile was created).

- [ ] **Step 3: Implement `fallback-boot` in `offerResumeCpus()` and `offerResume()`**

- `offerResumeCpus()`: keep auto-reload onto the snapshot's CPU count when allowed on a plain load. When blocked on a plain load (even if `meta.devices.data` is true), delete the stale snapshot, toast *"Couldn't resume saved session: <reason>. Started fresh with your saved files."*, update `ui.check("session", ...)`, and boot fresh onto `/data` instead of calling `keepSession()`. Keep existing prompt/keep rules only for explicit `Reboot` (`resumeRequest === "fresh"`).
- `offerResume()`: use `sessionMismatchDetail()`. On any mismatch during a plain load (except `otherTab` lock), delete the stale snapshot, toast the non-fatal fallback notice, update `ui.check("session", ...)`, and return `null` so boot proceeds normally on `/data`.

- [ ] **Step 4: Implement held `.kwprofile` export & Drive backup helper**

- For `includeSnapshot: false` (default portable backup): sync disk, export `.kwsparse.gz` (`vm.exportDisk(0)` in worker mode, `exportDataDisk(d)` inline), build `ProfileManifest` with `sanitizeManifestSettings(cfg.settings)`.
- For `includeSnapshot: true` while running: call `KW.suspend!({ hold: true })` (seals `/data` without a separate `sync()`), read disk via `vm.exportDisk(0)` / `exportDataDisk(d)` and encoded snapshot via `loadSessionRaw(profile.id)`, assemble `.kwprofile` / upload to Drive, then call `continueHeld()`.
- Wire `KW.profiles` (`createLocalBrowserStorage`) with real callbacks for `exportArchive` and `importArchive` (handling inactive profile OPFS export/import via `runDataJob`).

- [ ] **Step 5: Scope `kw-resume` with `profileId` in `web/src/ui.ts`**

Store JSON `{ mode, profileId }` or a companion `kw-resume-profile` key in `sessionStorage`; `takeResumeRequest()` returns `null` if the stored `profileId` differs from `activeProfileId()`.

- [ ] **Step 6: Run all web unit tests and typecheck**

Run: `node --test web/test/*.test.ts` and `pnpm typecheck:web`
Expected: PASS, 0 TS errors.

- [ ] **Step 7: Commit**

```bash
git add web/src/boot.ts web/src/ui.ts
git commit -m "web: integrate multi-user profiles, compatibility fallback, and Drive backup in boot"
```

---

### Task 9: Settings → Session UI for profiles, backups & Google Drive

**Files:**
- Modify: `web/src/components/Settings.tsx` (expand `Session` section)
- Create: `web/src/components/SessionProfiles.tsx` (keeps `Settings.tsx` concise)

**Interfaces:**
- Consumes: `KW.profiles`, `KW.backupToDrive`, `KW.restoreFromDrive`, `auth-client.ts`, `drive-backup.ts`.

- [ ] **Step 1: Build `web/src/components/SessionProfiles.tsx`**

Sections using existing `AppShell` / `H3` / `btn btn-sm` styling:
- **Profiles**: list all profiles (active badge, disk name tooltip), **Switch** (flushes/reloads with `?profile=<id>`), **Open in new tab**, **Rename**, **Delete** (confirmation dialog; disabled on `"default"`), **New profile**.
- **Local Backups**: **Export backup (.kwsparse.gz)** with checkbox *Include running session (this device/release only)* switching to `.kwprofile`, and **Import backup…** file picker offering *As new profile (default)* or *Replace active profile*.
- **Google Drive Sync** (hidden or showing "Not configured on this server" when `!KW.authConfigured`): signed-out **Sign in with Google** button (warns before redirect if VM has unsaved work); signed-in account email + **Save to Drive** (with optional snapshot checkbox) + **Restore from Drive** list + **Sign out**.

- [ ] **Step 2: Render `<SessionProfiles />` inside `Settings.tsx`'s `session` section**

- [ ] **Step 3: Full verification**

Run:
- `pnpm typecheck`
- `pnpm typecheck:web`
- `node --test web/test/auth-crypto.test.ts web/test/profiles.test.ts web/test/session-compat.test.ts web/test/archive.test.ts web/test/drive-backup.test.ts web/test/autosuspend.test.ts test/data-disk-identity.test.ts`
- `pnpm build:web` (confirm Vite + Nitro compile all handlers with zero errors)
Expected: All PASS.

- [ ] **Step 4: Commit**

```bash
git add web/src/components/SessionProfiles.tsx web/src/components/Settings.tsx
git commit -m "web: add profile switcher, local backup, and Google Drive controls to Settings"
```

---

## Self-Review Check

- **Spec coverage:** Auth backend (Task 1), multi-user registry & key scoping & `reset.html` (Task 2), per-profile disk & `preserveIdentity` (Task 3), per-profile snapshot store & structured mismatch (Task 4), `.kwprofile` codec & `ProfileStorage` seam (Task 5), auth client & Drive `appDataFolder` client (Task 6), `<LoginGate />` & `main.tsx` (Task 7), `boot.ts` runtime integration + `fallback-boot` + held export (Task 8), Settings UI (Task 9). Every spec requirement maps to a task.
- **Type consistency:** `ProfileRecord`, `ProfileManifest`, `DecodedKwProfile`, `DriveBackupSummary`, `AuthUser`, `AuthStatus`, `SessionMismatch`, `ImportResult`, and `ProfileStorage` match identically across Tasks 1–9.
- **Review Focus coverage:** All 5 failure modes have explicit failing tests in Tasks 1, 4, 5, and 6.
- **No backend DB, no R2, no live 9p Drive mount, no kernel/ABI edits, no new npm deps.**
