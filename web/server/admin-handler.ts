// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Pure Request -> Response handler for /api/admin/**.
// Data endpoints (/overview, /users, /events) remain strictly GET-only and
// SELECT-only. TOTP 2FA supports both env secret (ADMIN_TOTP_SECRET) and
// self-serve QR enrollment stored AES-256-GCM encrypted in D1.
import {
	clearAccessEvents, disableAdmin2fa, enableAdmin2fa, getAdmin2faGuard, isAdminSession,
	isValidAccessEvent, LIVE_WINDOW_MS, parseUserSort, queryAdminEvents, queryAdminOverview,
	queryAdminUsers, recordAdmin2faFailure, recordAdmin2faSuccess, setAdmin2faPending,
	setAdmin2faRecoveryHashes, type AccessEventType, type D1DatabaseLike,
} from "./access-db.ts";
import {
	formatSetCookie, parseCookies, sealCookie, unsealCookie, type AuthEnv, type AuthSession,
} from "./auth-crypto.ts";
import { emitObsLog, reqCountry } from "./obs-log.ts";
import { encodeQr } from "./qr.ts";
import {
	buildOtpAuthUri, consumeRecoveryHash, decodeBase32, generateRecoveryCodes,
	generateTotpSecret, hashRecoveryCode, normalizeRecoveryCode, verifyTotpCode,
	type AdminTotpConfig,
} from "./totp.ts";

const AUTH_COOKIE = "kw_auth";
export const ADMIN_2FA_COOKIE = "kw_admin_2fa";
const ADMIN_2FA_MAX_AGE_S = 12 * 3600;
const NO_TOTP: AdminTotpConfig = { configured: false, key: null, source: "none" };

interface Admin2faCookiePayload {
	sub: string;
	email: string;
	iat: number;
	exp: number;
}

interface SealedTotpPayload {
	b32: string;
	iat: number;
}

const SEC_HEADERS: Record<string, string> = {
	"content-type": "application/json; charset=utf-8",
	"cache-control": "no-store",
	"x-content-type-options": "nosniff",
	"x-frame-options": "DENY",
	"referrer-policy": "no-referrer",
};

const isHttps = (req: Request): boolean =>
	req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() === "https" || new URL(req.url).protocol === "https:";

function isSameOrigin(req: Request): boolean {
	const origin = req.headers.get("origin");
	if (!origin) return false;
	try {
		return new URL(origin).origin === new URL(req.url).origin;
	} catch {
		return false;
	}
}

function json(body: unknown, status = 200, extra: Record<string, string> = {}, cookies: string[] = []): Response {
	const headers = new Headers({ ...SEC_HEADERS, ...extra });
	for (const c of cookies) headers.append("set-cookie", c);
	return new Response(JSON.stringify(body), { status, headers });
}

function parseIntParam(raw: string | null): number | undefined {
	if (raw === null || raw === "") return undefined;
	const n = Number(raw);
	return Number.isFinite(n) ? n : undefined;
}

/** True only when kw_admin_2fa is valid, unexpired, and bound to this exact admin session. */
export async function isAdmin2faVerified(
	req: Request,
	env: AuthEnv,
	session: AuthSession,
	now: number = Date.now(),
): Promise<boolean> {
	const cookies = parseCookies(req.headers.get("cookie"));
	const payload = await unsealCookie<Admin2faCookiePayload>(cookies[ADMIN_2FA_COOKIE], env.cookieSecret);
	if (!payload) return false;
	return payload.sub === session.sub && payload.email === session.email && typeof payload.exp === "number" && now < payload.exp;
}

/** Resolve active TOTP config: non-empty env secret takes precedence over D1 enrollment. */
export async function resolveAdminTotp(
	envTotp: AdminTotpConfig,
	db: D1DatabaseLike | null,
	sub: string,
	cookieSecret: Uint8Array,
): Promise<AdminTotpConfig> {
	if (envTotp.configured) return { ...envTotp, source: "env" };
	if (!db) return NO_TOTP;
	const guard = await getAdmin2faGuard(db, sub);
	if (!guard.totpEnabled) return NO_TOTP;
	if (!guard.totpSealed) return { configured: true, key: null, source: "db" };
	const payload = await unsealCookie<SealedTotpPayload>(guard.totpSealed, cookieSecret);
	const key = payload?.b32 ? decodeBase32(payload.b32) : null;
	if (!key || key.byteLength < 10) return { configured: true, key: null, source: "db", recoveryRemaining: guard.totpRecoveryHashes.length };
	return { configured: true, key, source: "db", recoveryRemaining: guard.totpRecoveryHashes.length };
}

async function createHashedRecoverySet(sub: string, secret: Uint8Array): Promise<{ recoveryCodes: string[]; hashes: string[] }> {
	const recoveryCodes = generateRecoveryCodes();
	const hashes: string[] = [];
	for (const code of recoveryCodes) {
		const norm = normalizeRecoveryCode(code)!;
		hashes.push(await hashRecoveryCode(norm, sub, secret));
	}
	return { recoveryCodes, hashes };
}

async function readVerifyBody(req: Request): Promise<{ code: string; recoveryCode: string } | null> {
	const raw = await req.text().catch(() => "");
	if (!raw || raw.length > 256) return null;
	try {
		const parsed = JSON.parse(raw) as { code?: unknown; recoveryCode?: unknown };
		return {
			code: typeof parsed.code === "string" ? parsed.code.replace(/\s+/g, "") : "",
			recoveryCode: typeof parsed.recoveryCode === "string" ? parsed.recoveryCode.trim() : "",
		};
	} catch {
		return null;
	}
}

async function readCodeBody(req: Request): Promise<string | null> {
	const raw = await req.text().catch(() => "");
	if (!raw || raw.length > 256) return null;
	try {
		const parsed = JSON.parse(raw) as { code?: unknown };
		return typeof parsed.code === "string" ? parsed.code.replace(/\s+/g, "") : "";
	} catch {
		return null;
	}
}

async function make2faCookie(session: AuthSession, env: AuthEnv, secure: boolean, now: number): Promise<{ cookie: string; exp: number }> {
	const exp = now + ADMIN_2FA_MAX_AGE_S * 1000;
	const payload: Admin2faCookiePayload = { sub: session.sub, email: session.email, iat: now, exp };
	const cookie = formatSetCookie(ADMIN_2FA_COOKIE, await sealCookie(payload, env.cookieSecret), {
		maxAge: ADMIN_2FA_MAX_AGE_S,
		secure,
		sameSite: "Strict",
	});
	return { cookie, exp };
}

/** Pure admin API handler (directly testable with node:sqlite). */
export async function handleAdminApi(
	req: Request,
	env: AuthEnv | null,
	adminEmails: Set<string>,
	db: D1DatabaseLike | null,
	now: number = Date.now(),
	envTotp: AdminTotpConfig = NO_TOTP,
): Promise<Response> {
	const url = new URL(req.url);
	const route = url.pathname.replace(/^\/api\/admin/, "").replace(/\/+$/, "") || "/";
	const secure = isHttps(req);
	const clear2fa = formatSetCookie(ADMIN_2FA_COOKIE, "", { maxAge: 0, secure, sameSite: "Strict" });
	const isPostAction =
		route === "/2fa/verify" || route === "/2fa/lock"
		|| route === "/2fa/setup" || route === "/2fa/enable" || route === "/2fa/disable"
		|| route === "/2fa/recovery/regenerate"
		|| route === "/events/clear";

	if (isPostAction) {
		if (req.method !== "POST") return json({ error: "Method not allowed" }, 405, { allow: "POST" });
		if (!isSameOrigin(req)) {
			emitObsLog("warn", route === "/events/clear" ? "admin.denied" : "admin.2fa.denied", {
				route: url.pathname, method: "POST", status: 403, country: reqCountry(req), reason: "cross_origin",
			});
			return json({ error: "Cross-origin request rejected" }, 403);
		}
	} else if (req.method !== "GET") {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: req.method, status: 405, country: reqCountry(req), reason: "method_not_allowed" });
		return json({ error: "Admin data API accepts GET only" }, 405, { allow: "GET" });
	}

	if (!env) return json({ error: "Authentication is not configured on this server" }, 503);
	const cookies = parseCookies(req.headers.get("cookie"));
	const session = await unsealCookie<AuthSession>(cookies[AUTH_COOKIE], env.cookieSecret);
	if (!session?.refreshToken) {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: req.method, status: 401, country: reqCountry(req), reason: "unsigned" });
		return json({ error: "Sign in required" }, 401);
	}
	if (adminEmails.size === 0) {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: req.method, status: 403, country: reqCountry(req), reason: "admin_emails_unset" });
		return json({ error: "Admin access is not configured" }, 403);
	}
	if (!isAdminSession(session, adminEmails)) {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: req.method, status: 403, country: reqCountry(req), reason: "not_admin" });
		return json({ error: "Forbidden" }, 403);
	}

	if (route === "/2fa/lock") {
		emitObsLog("info", "admin.2fa.lock", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req) });
		return json({ ok: true }, 200, {}, [clear2fa]);
	}

	let totp: AdminTotpConfig;
	try {
		totp = await resolveAdminTotp(envTotp, db, session.sub, env.cookieSecret);
	} catch (e) {
		emitObsLog("error", "admin.error", { route: url.pathname, method: req.method, status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "totp_resolve_failed" });
		return json({ error: "Failed to read 2FA configuration" }, 500);
	}

	if (route === "/2fa/setup") {
		if (totp.source === "env") return json({ error: "2FA is managed by Worker secret; update it in Cloudflare" }, 409);
		if (!db) return json({ error: "D1 database binding (DB) is not configured" }, 503);
		if (totp.configured) {
			if (!totp.key) return json({ error: "2FA configuration is invalid" }, 503);
			if (!(await isAdmin2faVerified(req, env, session, now))) {
				return json({ error: "2FA verification required before rotating", code: "2fa_required" }, 403);
			}
		}
		const secret = generateTotpSecret();
		const otpauth = buildOtpAuthUri(session.email, secret);
		const qr = encodeQr(otpauth);
		const pendingSealed = await sealCookie({ b32: secret, iat: now } satisfies SealedTotpPayload, env.cookieSecret);
		try {
			await setAdmin2faPending(db, session.sub, pendingSealed);
		} catch (e) {
			emitObsLog("error", "admin.error", { route: url.pathname, method: "POST", status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "2fa_setup_failed" });
			return json({ error: "Failed to store pending 2FA setup" }, 500);
		}
		emitObsLog("info", "admin.2fa.setup_started", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req) });
		return json({
			ok: true,
			secret,
			qr: { viewSize: qr.viewSize, path: qr.path },
			rotating: totp.configured,
		});
	}

	if (route === "/2fa/enable") {
		if (totp.source === "env") return json({ error: "2FA is managed by Worker secret" }, 409);
		if (!db) return json({ error: "D1 database binding (DB) is not configured" }, 503);
		const code = await readCodeBody(req);
		if (code === null || !/^\d{6}$/.test(code)) return json({ error: "Enter a 6-digit authenticator code" }, 400);
		let matchedStep = -1;
		try {
			const guard = await getAdmin2faGuard(db, session.sub);
			if (guard.lockedUntil > now) {
				const retryAfterSec = Math.max(1, Math.ceil((guard.lockedUntil - now) / 1000));
				return json({ error: `Too many failed codes. Try again in ${Math.ceil(retryAfterSec / 60)} min.`, retryAfterSec }, 429, { "retry-after": String(retryAfterSec) });
			}
			if (!guard.totpPendingSealed) return json({ error: "Start 2FA setup first to generate a QR code" }, 400);
			const pending = await unsealCookie<SealedTotpPayload>(guard.totpPendingSealed, env.cookieSecret);
			const pendingKey = pending?.b32 ? decodeBase32(pending.b32) : null;
			if (!pendingKey || pendingKey.byteLength < 10) return json({ error: "Pending 2FA setup expired; generate a new QR code" }, 400);
			const check = await verifyTotpCode(pendingKey, code, now, guard.lastStep);
			if (!check.ok) {
				const after = await recordAdmin2faFailure(db, session.sub, now);
				const locked = after.lockedUntil > now;
				emitObsLog("warn", locked ? "admin.2fa.locked" : "admin.2fa.denied", {
					route: url.pathname, method: "POST", status: locked ? 429 : 401, country: reqCountry(req), reason: locked ? "max_attempts" : "invalid_enable_code",
				});
				if (locked) {
					const retryAfterSec = Math.max(1, Math.ceil((after.lockedUntil - now) / 1000));
					return json({ error: `Too many failed codes. Locked for ${Math.ceil(retryAfterSec / 60)} min.`, retryAfterSec }, 429, { "retry-after": String(retryAfterSec) });
				}
				return json({ error: "Invalid code. Check your phone's clock and try again." }, 401);
			}
			matchedStep = check.step;
			const { recoveryCodes, hashes } = await createHashedRecoverySet(session.sub, env.cookieSecret);
			await enableAdmin2fa(db, session.sub, guard.totpPendingSealed, matchedStep, hashes, now);
			const { cookie, exp } = await make2faCookie(session, env, secure, now);
			emitObsLog("info", "admin.2fa.enabled", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req) });
			return json({ ok: true, expiresAt: exp, recoveryCodes }, 200, {}, [cookie]);
		} catch (e) {
			emitObsLog("error", "admin.error", { route: url.pathname, method: "POST", status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "2fa_enable_failed" });
			return json({ error: "Failed to enable 2FA" }, 500);
		}
	}

	if (route === "/2fa/recovery/regenerate") {
		if (totp.source === "env") return json({ error: "2FA is managed by Worker secret; recovery keys apply to D1 enrollment" }, 409);
		if (!db) return json({ error: "D1 database binding (DB) is not configured" }, 503);
		if (!totp.configured || !totp.key) return json({ error: "2FA is not enabled" }, 400);
		if (!(await isAdmin2faVerified(req, env, session, now))) {
			return json({ error: "2FA verification required", code: "2fa_required" }, 403);
		}
		const code = await readCodeBody(req);
		if (code === null || !/^\d{6}$/.test(code)) return json({ error: "Enter a current 6-digit code to regenerate keys" }, 400);
		try {
			const guard = await getAdmin2faGuard(db, session.sub);
			if (guard.lockedUntil > now) {
				const retryAfterSec = Math.max(1, Math.ceil((guard.lockedUntil - now) / 1000));
				return json({ error: `Too many failed codes. Try again in ${Math.ceil(retryAfterSec / 60)} min.`, retryAfterSec }, 429, { "retry-after": String(retryAfterSec) });
			}
			const check = await verifyTotpCode(totp.key, code, now, guard.lastStep);
			if (!check.ok) {
				await recordAdmin2faFailure(db, session.sub, now);
				emitObsLog("warn", "admin.2fa.denied", { route: url.pathname, method: "POST", status: 401, country: reqCountry(req), reason: "invalid_regen_code" });
				return json({ error: "Invalid or already used code" }, 401);
			}
			const { recoveryCodes, hashes } = await createHashedRecoverySet(session.sub, env.cookieSecret);
			await setAdmin2faRecoveryHashes(db, session.sub, hashes, true, check.step);
			emitObsLog("warn", "admin.2fa.recovery_regenerated", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req) });
			return json({ ok: true, recoveryCodes });
		} catch (e) {
			emitObsLog("error", "admin.error", { route: url.pathname, method: "POST", status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "recovery_regen_failed" });
			return json({ error: "Failed to regenerate recovery keys" }, 500);
		}
	}

	if (route === "/2fa/disable") {
		if (totp.source === "env") return json({ error: "2FA is managed by Worker secret; remove it in Cloudflare" }, 409);
		if (!db) return json({ error: "D1 database binding (DB) is not configured" }, 503);
		if (!totp.configured) return json({ ok: true }, 200, {}, [clear2fa]);
		if (!totp.key) return json({ error: "2FA configuration is invalid" }, 503);
		if (!(await isAdmin2faVerified(req, env, session, now))) {
			return json({ error: "2FA verification required", code: "2fa_required" }, 403);
		}
		const code = await readCodeBody(req);
		if (code === null || !/^\d{6}$/.test(code)) return json({ error: "Enter a current 6-digit code to disable 2FA" }, 400);
		try {
			const guard = await getAdmin2faGuard(db, session.sub);
			if (guard.lockedUntil > now) {
				const retryAfterSec = Math.max(1, Math.ceil((guard.lockedUntil - now) / 1000));
				return json({ error: `Too many failed codes. Try again in ${Math.ceil(retryAfterSec / 60)} min.`, retryAfterSec }, 429, { "retry-after": String(retryAfterSec) });
			}
			const check = await verifyTotpCode(totp.key, code, now, guard.lastStep);
			if (!check.ok) {
				await recordAdmin2faFailure(db, session.sub, now);
				emitObsLog("warn", "admin.2fa.denied", { route: url.pathname, method: "POST", status: 401, country: reqCountry(req), reason: "invalid_disable_code" });
				return json({ error: "Invalid or already used code" }, 401);
			}
			await disableAdmin2fa(db, session.sub, now);
		} catch (e) {
			emitObsLog("error", "admin.error", { route: url.pathname, method: "POST", status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "2fa_disable_failed" });
			return json({ error: "Failed to disable 2FA" }, 500);
		}
		emitObsLog("warn", "admin.2fa.disabled", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req) });
		return json({ ok: true }, 200, {}, [clear2fa]);
	}

	if (route === "/2fa/verify") {
		if (!totp.configured) return json({ error: "2FA is not enabled" }, 400);
		if (!totp.key) return json({ error: "2FA configuration is invalid" }, 503);
		const body = await readVerifyBody(req);
		if (!body) return json({ error: "Invalid request" }, 400);
		const useRecovery = Boolean(body.recoveryCode && !body.code);
		if (useRecovery) {
			if (!db || totp.source !== "db") return json({ error: "Recovery keys are not available for env-managed 2FA" }, 400);
			if (!normalizeRecoveryCode(body.recoveryCode)) return json({ error: "Enter a valid recovery key (XXXX-XXXX)" }, 400);
		} else if (!/^\d{6}$/.test(body.code)) {
			return json({ error: "Enter a 6-digit authenticator code" }, 400);
		}
		try {
			const guard = db ? await getAdmin2faGuard(db, session.sub) : { fails: 0, lockedUntil: 0, lastStep: -1, totpRecoveryHashes: [] as string[] };
			if (guard.lockedUntil > now) {
				const retryAfterSec = Math.max(1, Math.ceil((guard.lockedUntil - now) / 1000));
				emitObsLog("warn", "admin.2fa.locked", { route: url.pathname, method: "POST", status: 429, country: reqCountry(req), reason: "locked_out" });
				return json({ error: `Too many failed codes. Try again in ${Math.ceil(retryAfterSec / 60)} min.`, retryAfterSec }, 429, { "retry-after": String(retryAfterSec) });
			}
			if (useRecovery && db) {
				const rec = await consumeRecoveryHash(guard.totpRecoveryHashes, body.recoveryCode, session.sub, env.cookieSecret);
				if (!rec.ok) {
					const after = await recordAdmin2faFailure(db, session.sub, now);
					const locked = after.lockedUntil > now;
					emitObsLog("warn", locked ? "admin.2fa.locked" : "admin.2fa.denied", {
						route: url.pathname, method: "POST", status: locked ? 429 : 401, country: reqCountry(req), reason: locked ? "max_attempts" : "invalid_recovery_code",
					});
					if (locked) {
						const retryAfterSec = Math.max(1, Math.ceil((after.lockedUntil - now) / 1000));
						return json({ error: `Too many failed codes. Locked for ${Math.ceil(retryAfterSec / 60)} min.`, retryAfterSec }, 429, { "retry-after": String(retryAfterSec) });
					}
					return json({ error: "Invalid or already used recovery key" }, 401);
				}
				await setAdmin2faRecoveryHashes(db, session.sub, rec.remainingHashes, true);
				const { cookie, exp } = await make2faCookie(session, env, secure, now);
				emitObsLog("warn", "admin.2fa.recovery_used", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req), reason: `remaining=${rec.remainingHashes.length}` });
				return json({ ok: true, expiresAt: exp, usedRecovery: true, remaining: rec.remainingHashes.length }, 200, {}, [cookie]);
			}
			const check = await verifyTotpCode(totp.key, body.code, now, guard.lastStep);
			if (!check.ok) {
				const after = db ? await recordAdmin2faFailure(db, session.sub, now) : { fails: 1, lockedUntil: 0, lastStep: -1 };
				const locked = after.lockedUntil > now;
				emitObsLog("warn", locked ? "admin.2fa.locked" : "admin.2fa.denied", {
					route: url.pathname, method: "POST", status: locked ? 429 : 401, country: reqCountry(req), reason: locked ? "max_attempts" : "invalid_code",
				});
				if (locked) {
					const retryAfterSec = Math.max(1, Math.ceil((after.lockedUntil - now) / 1000));
					return json({ error: `Too many failed codes. Locked for ${Math.ceil(retryAfterSec / 60)} min.`, retryAfterSec }, 429, { "retry-after": String(retryAfterSec) });
				}
				return json({ error: "Invalid or already used code" }, 401);
			}
			if (db) await recordAdmin2faSuccess(db, session.sub, check.step);
		} catch (e) {
			emitObsLog("error", "admin.error", { route: url.pathname, method: "POST", status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "2fa_guard_failed" });
			return json({ error: "Could not verify 2FA state" }, 500);
		}
		const { cookie, exp } = await make2faCookie(session, env, secure, now);
		emitObsLog("info", "admin.2fa.ok", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req) });
		return json({ ok: true, expiresAt: exp }, 200, {}, [cookie]);
	}

	if (route === "/events/clear") {
		if (!totp.configured) {
			emitObsLog("warn", "admin.denied", { route: url.pathname, method: "POST", status: 403, country: reqCountry(req), reason: "2fa_not_enabled" });
			return json({ error: "Enable 2FA before clearing logs", code: "2fa_required" }, 403);
		}
		if (!totp.key) return json({ error: "2FA configuration is invalid" }, 503);
		if (!(await isAdmin2faVerified(req, env, session, now))) {
			emitObsLog("warn", "admin.denied", { route: url.pathname, method: "POST", status: 403, country: reqCountry(req), reason: "2fa_required" });
			return json({ error: "2FA verification required", code: "2fa_required" }, 403);
		}
		if (!db) return json({ error: "D1 database binding (DB) is not configured", dbBound: false }, 503);
		const raw = await req.text().catch(() => "");
		let confirm = "";
		try {
			const parsed = JSON.parse(raw) as { confirm?: unknown };
			confirm = typeof parsed.confirm === "string" ? parsed.confirm : "";
		} catch {
			return json({ error: "Invalid JSON" }, 400);
		}
		if (confirm !== "CLEAR") return json({ error: "Confirmation required" }, 400);
		try {
			const deleted = await clearAccessEvents(db);
			emitObsLog("warn", "admin.events.cleared", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req), reason: `deleted=${deleted}` });
			return json({ ok: true, deleted });
		} catch (e) {
			emitObsLog("error", "admin.error", { route: url.pathname, method: "POST", status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "clear_failed" });
			return json({ error: "Failed to clear access logs" }, 500);
		}
	}

	// Enforce Factor 2 across every admin GET route whenever 2FA is active.
	let twoFaVerified = false;
	if (totp.configured) {
		if (!totp.key) return json({ error: "2FA configuration is invalid" }, 503);
		twoFaVerified = await isAdmin2faVerified(req, env, session, now);
		if (!twoFaVerified) {
			emitObsLog("warn", "admin.denied", { route: url.pathname, method: "GET", status: 403, country: reqCountry(req), reason: "2fa_required" });
			return json({ error: "2FA verification required", code: "2fa_required" }, 403);
		}
	}

	try {
		if (route === "/overview") {
			if (!db) {
				return json({
					dbBound: false,
					now,
					twoFactor: { enabled: totp.configured, verified: twoFaVerified, source: totp.source ?? "none", recoveryRemaining: totp.recoveryRemaining ?? 0 },
					totals: { users: 0, active24h: 0, active7d: 0, active30d: 0, signIns24h: 0, refreshes24h: 0, signOuts24h: 0 },
					live: { total: 0, signedIn: 0, guests: 0, tabs: 0, windowMs: LIVE_WINDOW_MS },
					hourly: [],
					countries: [],
				});
			}
			const ov = await queryAdminOverview(db, now);
			return json({ ...ov, twoFactor: { enabled: totp.configured, verified: twoFaVerified, source: totp.source ?? "none", recoveryRemaining: totp.recoveryRemaining ?? 0 } });
		}

		if (route === "/users") {
			if (!db) return json({ error: "D1 database binding (DB) is not configured", dbBound: false }, 503);
			const q = url.searchParams.get("q") ?? undefined;
			const sort = parseUserSort(url.searchParams.get("sort"));
			const limit = parseIntParam(url.searchParams.get("limit"));
			const offset = parseIntParam(url.searchParams.get("offset"));
			return json(await queryAdminUsers(db, { q, sort, limit, offset, now }));
		}

		if (route === "/events") {
			if (!db) return json({ error: "D1 database binding (DB) is not configured", dbBound: false }, 503);
			const rawEvent = url.searchParams.get("event")?.trim() ?? "";
			let eventFilter: AccessEventType | null = null;
			if (rawEvent) {
				if (!isValidAccessEvent(rawEvent)) return json({ error: `Invalid event filter: ${rawEvent}` }, 400);
				eventFilter = rawEvent;
			}
			const sub = url.searchParams.get("sub")?.trim() || null;
			const limit = parseIntParam(url.searchParams.get("limit"));
			const offset = parseIntParam(url.searchParams.get("offset"));
			return json(await queryAdminEvents(db, { event: eventFilter, sub, limit, offset }));
		}
	} catch (e) {
		emitObsLog("error", "admin.error", { route: url.pathname, method: "GET", status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "query_failed" });
		return json({ error: `Failed to query access log: ${(e as Error)?.message ?? String(e)}` }, 500);
	}

	return json({ error: "Not found" }, 404);
}
