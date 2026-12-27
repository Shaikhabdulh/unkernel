// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Pure Request -> Response handler for lightweight live presence heartbeats
// (POST /api/presence). Derives user identity strictly from the verified
// HttpOnly session cookie, never from the request body.
import { recordPresenceHeartbeat, removePresenceSession, type D1DatabaseLike } from "./access-db.ts";
import { parseCookies, unsealCookie, type AuthEnv, type AuthSession } from "./auth-crypto.ts";
import { reqCountry } from "./obs-log.ts";

const AUTH_COOKIE = "kw_auth";
const SID_RE = /^[A-Za-z0-9_-]{16,64}$/;
const MAX_BODY_BYTES = 512;

function isSameOrigin(req: Request): boolean {
	const origin = req.headers.get("origin");
	if (!origin) return true;
	try {
		return new URL(origin).origin === new URL(req.url).origin;
	} catch {
		return false;
	}
}

export async function handlePresence(
	req: Request,
	authEnv: AuthEnv | null,
	db: D1DatabaseLike | null,
	now: number = Date.now(),
	opts: { prune?: boolean } = {},
): Promise<Response> {
	if (req.method !== "POST") {
		return new Response(null, { status: 405, headers: { allow: "POST", "cache-control": "no-store" } });
	}
	if (!isSameOrigin(req)) {
		return new Response(null, { status: 403, headers: { "cache-control": "no-store" } });
	}
	if (!db) {
		return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
	}

	const rawText = await req.text().catch(() => "");
	if (!rawText || rawText.length > MAX_BODY_BYTES) {
		return new Response(null, { status: 400, headers: { "cache-control": "no-store" } });
	}
	let body: { sid?: unknown; leave?: unknown };
	try {
		const parsed: unknown = JSON.parse(rawText);
		if (!parsed || typeof parsed !== "object") return new Response(null, { status: 400, headers: { "cache-control": "no-store" } });
		body = parsed as { sid?: unknown; leave?: unknown };
	} catch {
		return new Response(null, { status: 400, headers: { "cache-control": "no-store" } });
	}
	const sid = typeof body.sid === "string" ? body.sid : "";
	if (!SID_RE.test(sid)) {
		return new Response(null, { status: 400, headers: { "cache-control": "no-store" } });
	}

	try {
		if (body.leave === true) {
			await removePresenceSession(db, sid);
		} else {
			let userSub: string | null = null;
			if (authEnv) {
				const cookies = parseCookies(req.headers.get("cookie"));
				const session = await unsealCookie<AuthSession>(cookies[AUTH_COOKIE], authEnv.cookieSecret);
				if (session?.refreshToken && session.sub) userSub = session.sub;
			}
			const prune = opts.prune ?? Math.random() < 0.05;
			await recordPresenceHeartbeat(db, {
				sessionId: sid,
				userSub,
				country: reqCountry(req),
				at: now,
				prune,
			});
		}
	} catch {
		/* presence is best-effort telemetry and must never disturb users */
	}
	return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
}
