// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Pure Request -> Response handler for /api/admin/**.
// Data endpoints (/overview, /users, /events) remain strictly GET-only and
// SELECT-only. Optional RFC 6238 TOTP 2FA uses POST /api/admin/2fa/{verify,lock}
// with SameSite=Strict HttpOnly cookies, same-origin CSRF checks, and D1 lockout.
import {
	clearAccessEvents, getAdmin2faGuard, isAdminSession, isValidAccessEvent, LIVE_WINDOW_MS, parseUserSort,
	queryAdminEvents, queryAdminOverview, queryAdminUsers, recordAdmin2faFailure,
	recordAdmin2faSuccess, type AccessEventType, type D1DatabaseLike,
} from "./access-db.ts";
import {
	formatSetCookie, parseCookies, sealCookie, unsealCookie, type AuthEnv, type AuthSession,
} from "./auth-crypto.ts";
import { emitObsLog, reqCountry } from "./obs-log.ts";
import { verifyTotpCode, type AdminTotpConfig } from "./totp.ts";

const AUTH_COOKIE = "kw_auth";
export const ADMIN_2FA_COOKIE = "kw_admin_2fa";
const ADMIN_2FA_MAX_AGE_S = 12 * 3600;
const NO_TOTP: AdminTotpConfig = { configured: false, key: null };

interface Admin2faCookiePayload {
	sub: string;
	email: string;
	iat: number;
	exp: number;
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

/** Pure admin API handler (directly testable with node:sqlite). */
export async function handleAdminApi(
	req: Request,
	env: AuthEnv | null,
	adminEmails: Set<string>,
	db: D1DatabaseLike | null,
	now: number = Date.now(),
	totp: AdminTotpConfig = NO_TOTP,
): Promise<Response> {
	const url = new URL(req.url);
	const route = url.pathname.replace(/^\/api\/admin/, "").replace(/\/+$/, "") || "/";
	const secure = isHttps(req);
	const clear2fa = formatSetCookie(ADMIN_2FA_COOKIE, "", { maxAge: 0, secure, sameSite: "Strict" });
	const is2faPost = route === "/2fa/verify" || route === "/2fa/lock";
	const isClearPost = route === "/events/clear";

	if (is2faPost || isClearPost) {
		if (req.method !== "POST") {
			return json({ error: "Method not allowed" }, 405, { allow: "POST" });
		}
		if (!isSameOrigin(req)) {
			emitObsLog("warn", isClearPost ? "admin.denied" : "admin.2fa.denied", { route: url.pathname, method: "POST", status: 403, country: reqCountry(req), reason: "cross_origin" });
			return json({ error: "Cross-origin request rejected" }, 403);
		}
	} else if (req.method !== "GET") {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: req.method, status: 405, country: reqCountry(req), reason: "method_not_allowed" });
		return json({ error: "Admin data API accepts GET only" }, 405, { allow: "GET" });
	}

	if (!env) {
		return json({ error: "Google OAuth is not configured on this server" }, 503);
	}
	const cookies = parseCookies(req.headers.get("cookie"));
	const session = await unsealCookie<AuthSession>(cookies[AUTH_COOKIE], env.cookieSecret);
	if (!session?.refreshToken) {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: req.method, status: 401, country: reqCountry(req), reason: "unsigned" });
		return json({ error: "Sign in required" }, 401);
	}
	if (adminEmails.size === 0) {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: req.method, status: 403, country: reqCountry(req), reason: "admin_emails_unset" });
		return json({ error: "ADMIN_EMAILS is not configured on this server" }, 403);
	}
	if (!isAdminSession(session, adminEmails)) {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: req.method, status: 403, country: reqCountry(req), reason: "not_admin" });
		return json({ error: "Forbidden" }, 403);
	}

	if (route === "/2fa/lock") {
		emitObsLog("info", "admin.2fa.lock", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req) });
		return json({ ok: true }, 200, {}, [clear2fa]);
	}

	if (route === "/2fa/verify") {
		if (!totp.configured) return json({ error: "ADMIN_TOTP_SECRET is not configured" }, 400);
		if (!totp.key) return json({ error: "ADMIN_TOTP_SECRET is malformed" }, 503);
		const raw = await req.text().catch(() => "");
		if (!raw || raw.length > 256) return json({ error: "Invalid request" }, 400);
		let code = "";
		try {
			const parsed = JSON.parse(raw) as { code?: unknown };
			code = typeof parsed.code === "string" ? parsed.code.trim() : "";
		} catch {
			return json({ error: "Invalid JSON" }, 400);
		}
		if (!/^\d{6}$/.test(code)) {
			return json({ error: "Enter a 6-digit authenticator code" }, 400);
		}

		try {
			const guard = db ? await getAdmin2faGuard(db, session.sub) : { fails: 0, lockedUntil: 0, lastStep: -1 };
			if (guard.lockedUntil > now) {
				const retryAfterSec = Math.max(1, Math.ceil((guard.lockedUntil - now) / 1000));
				emitObsLog("warn", "admin.2fa.locked", { route: url.pathname, method: "POST", status: 429, country: reqCountry(req), reason: "locked_out" });
				return json({ error: `Too many failed codes. Try again in ${Math.ceil(retryAfterSec / 60)} min.`, retryAfterSec }, 429, { "retry-after": String(retryAfterSec) });
			}
			const check = await verifyTotpCode(totp.key, code, now, guard.lastStep);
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

		const payload: Admin2faCookiePayload = {
			sub: session.sub,
			email: session.email,
			iat: now,
			exp: now + ADMIN_2FA_MAX_AGE_S * 1000,
		};
		const twoFaCookie = formatSetCookie(ADMIN_2FA_COOKIE, await sealCookie(payload, env.cookieSecret), {
			maxAge: ADMIN_2FA_MAX_AGE_S,
			secure,
			sameSite: "Strict",
		});
		emitObsLog("info", "admin.2fa.ok", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req) });
		return json({ ok: true, expiresAt: payload.exp }, 200, {}, [twoFaCookie]);
	}

	if (isClearPost) {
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
		if (confirm !== "CLEAR") {
			return json({ error: "Confirmation required" }, 400);
		}
		try {
			const deleted = await clearAccessEvents(db);
			emitObsLog("warn", "admin.events.cleared", { route: url.pathname, method: "POST", status: 200, country: reqCountry(req), reason: `deleted=${deleted}` });
			return json({ ok: true, deleted });
		} catch (e) {
			emitObsLog("error", "admin.error", { route: url.pathname, method: "POST", status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "clear_failed" });
			return json({ error: "Failed to clear access logs" }, 500);
		}
	}

	// Enforce Factor 2 across every admin data route whenever ADMIN_TOTP_SECRET is configured.
	let twoFaVerified = false;
	if (totp.configured) {
		if (!totp.key) return json({ error: "ADMIN_TOTP_SECRET is malformed" }, 503);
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
					twoFactor: { enabled: totp.configured, verified: twoFaVerified },
					totals: { users: 0, active24h: 0, active7d: 0, active30d: 0, signIns24h: 0, refreshes24h: 0, signOuts24h: 0 },
					live: { total: 0, signedIn: 0, guests: 0, tabs: 0, windowMs: LIVE_WINDOW_MS },
					hourly: [],
					countries: [],
				});
			}
			const ov = await queryAdminOverview(db, now);
			return json({ ...ov, twoFactor: { enabled: totp.configured, verified: twoFaVerified } });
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
				if (!isValidAccessEvent(rawEvent)) {
					return json({ error: `Invalid event filter: ${rawEvent}` }, 400);
				}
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
