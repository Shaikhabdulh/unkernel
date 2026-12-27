// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Pure GET-only Request -> Response handler for /api/admin/**.
// Never mutates D1 or accepts non-GET methods.
import {
	isAdminSession, isValidAccessEvent, parseUserSort, queryAdminEvents,
	queryAdminOverview, queryAdminUsers, type AccessEventType, type D1DatabaseLike,
} from "./access-db.ts";
import { parseCookies, unsealCookie, type AuthEnv, type AuthSession } from "./auth-crypto.ts";
import { emitObsLog, reqCountry } from "./obs-log.ts";

const AUTH_COOKIE = "kw_auth";

const SEC_HEADERS: Record<string, string> = {
	"content-type": "application/json; charset=utf-8",
	"cache-control": "no-store",
	"x-content-type-options": "nosniff",
	"x-frame-options": "DENY",
	"referrer-policy": "no-referrer",
};

function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { ...SEC_HEADERS, ...extra },
	});
}

function parseIntParam(raw: string | null): number | undefined {
	if (raw === null || raw === "") return undefined;
	const n = Number(raw);
	return Number.isFinite(n) ? n : undefined;
}

/** Pure read-only admin API handler (directly testable with node:sqlite). */
export async function handleAdminApi(
	req: Request,
	env: AuthEnv | null,
	adminEmails: Set<string>,
	db: D1DatabaseLike | null,
	now: number = Date.now(),
): Promise<Response> {
	const url = new URL(req.url);
	if (req.method !== "GET") {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: req.method, status: 405, country: reqCountry(req), reason: "method_not_allowed" });
		return json({ error: "Read-only admin API accepts GET only" }, 405, { allow: "GET" });
	}
	if (!env) {
		return json({ error: "Google OAuth is not configured on this server" }, 503);
	}
	const cookies = parseCookies(req.headers.get("cookie"));
	const session = await unsealCookie<AuthSession>(cookies[AUTH_COOKIE], env.cookieSecret);
	if (!session?.refreshToken) {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: "GET", status: 401, country: reqCountry(req), reason: "unsigned" });
		return json({ error: "Sign in required" }, 401);
	}
	if (adminEmails.size === 0) {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: "GET", status: 403, country: reqCountry(req), reason: "admin_emails_unset" });
		return json({ error: "ADMIN_EMAILS is not configured on this server" }, 403);
	}
	if (!isAdminSession(session, adminEmails)) {
		emitObsLog("warn", "admin.denied", { route: url.pathname, method: "GET", status: 403, country: reqCountry(req), reason: "not_admin" });
		return json({ error: "Forbidden" }, 403);
	}

	const route = url.pathname.replace(/^\/api\/admin/, "").replace(/\/+$/, "") || "/";

	try {
		if (route === "/overview") {
			if (!db) {
				return json({
					dbBound: false,
					now,
					totals: { users: 0, active24h: 0, active7d: 0, active30d: 0, signIns24h: 0, refreshes24h: 0 },
				});
			}
			return json(await queryAdminOverview(db, now));
		}

		if (route === "/users") {
			if (!db) return json({ error: "D1 database binding (DB) is not configured", dbBound: false }, 503);
			const q = url.searchParams.get("q") ?? undefined;
			const sort = parseUserSort(url.searchParams.get("sort"));
			const limit = parseIntParam(url.searchParams.get("limit"));
			const offset = parseIntParam(url.searchParams.get("offset"));
			return json(await queryAdminUsers(db, { q, sort, limit, offset }));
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
			return json(await queryAdminEvents(db, {
				event: eventFilter,
				sub,
				limit,
				offset,
			}));
		}
	} catch (e) {
		emitObsLog("error", "admin.error", { route: url.pathname, method: "GET", status: 500, country: reqCountry(req), reason: (e as Error)?.message ?? "query_failed" });
		return json({ error: `Failed to query access log: ${(e as Error)?.message ?? String(e)}` }, 500);
	}

	return json({ error: "Not found" }, 404);
}
