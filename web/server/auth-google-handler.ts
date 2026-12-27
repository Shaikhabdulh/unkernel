// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Pure Request -> Response handler for Google OAuth 2.0 + PKCE (wrapped by
// server/auth-google.ts for Nitro; imported directly by unit tests).
import { extractRequestMeta, recordAccessEvent, removePresenceForUser, type AccessEventType, type D1DatabaseLike } from "./access-db.ts";
import { emitObsLog, reqCountry } from "./obs-log.ts";
import {
	createPkcePair, createState, formatSetCookie, parseCookies,
	safeReturnTo, sealCookie, unsealCookie, type AuthEnv, type AuthSession, type AuthUser, type OAuthTx,
} from "./auth-crypto.ts";

const AUTH_COOKIE = "kw_auth";
const TX_COOKIE = "kw_oauth_tx";
const TX_MAX_AGE_S = 600;
const AUTH_MAX_AGE_S = 30 * 24 * 3600;
const SCOPES = "openid email profile https://www.googleapis.com/auth/drive.appdata";

const isHttps = (req: Request): boolean =>
	req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() === "https" || new URL(req.url).protocol === "https:";

const json = (body: unknown, status = 200, cookies: string[] = []): Response => {
	const headers = new Headers({ "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
	for (const c of cookies) headers.append("set-cookie", c);
	return new Response(JSON.stringify(body), { status, headers });
};

const redirect = (location: string, cookies: string[] = []): Response => {
	const headers = new Headers({ location, "cache-control": "no-store" });
	for (const c of cookies) headers.append("set-cookie", c);
	return new Response(null, { status: 302, headers });
};

const publicUser = (s: AuthSession): AuthUser => ({
	sub: s.sub,
	email: s.email,
	name: s.name,
	...(s.picture ? { picture: s.picture } : {}),
});

async function tryLogAccess(
	db: D1DatabaseLike | null,
	req: Request,
	secret: Uint8Array,
	user: AuthUser,
	event: AccessEventType,
): Promise<void> {
	if (!db) return;
	try {
		const meta = await extractRequestMeta(req, secret);
		await recordAccessEvent(db, {
			sub: user.sub,
			email: user.email,
			name: user.name,
			picture: user.picture ?? null,
			event,
			country: meta.country,
			ipHash: meta.ipHash,
			userAgent: meta.userAgent,
		});
	} catch (e) {
		// Audit logging must never break login, token refresh, or logout.
		emitObsLog("error", "auth.d1_error", {
			route: "/api/auth/google",
			method: req.method,
			country: reqCountry(req),
			reason: (e as Error)?.message ?? "d1_write_failed",
		});
	}
}

/** Pure Request -> Response handler (directly unit-testable without Nitro). */
export async function handleGoogleAuth(
	req: Request,
	env: AuthEnv | null,
	fetchImpl: typeof fetch = fetch,
	db: D1DatabaseLike | null = null,
): Promise<Response> {
	const url = new URL(req.url);
	const route = url.pathname.replace(/^\/api\/auth\/google/, "").replace(/\/+$/, "") || "/";
	const secure = isHttps(req);
	const cookies = parseCookies(req.headers.get("cookie"));
	const clearAuth = formatSetCookie(AUTH_COOKIE, "", { maxAge: 0, secure });
	const clearTx = formatSetCookie(TX_COOKIE, "", { maxAge: 0, secure });

	if (route === "/status" && req.method === "GET") {
		if (!env) return json({ configured: false, signedIn: false });
		const session = await unsealCookie<AuthSession>(cookies[AUTH_COOKIE], env.cookieSecret);
		if (!session?.refreshToken) return json({ configured: true, signedIn: false });
		return json({ configured: true, signedIn: true, user: publicUser(session) });
	}

	if (!env) return json({ error: "Google OAuth is not configured on this server" }, 503);

	if (route === "/start" && req.method === "GET") {
		const returnTo = safeReturnTo(url.searchParams.get("returnTo"));
		const state = createState();
		const { verifier, challenge } = await createPkcePair();
		const tx: OAuthTx = { state, verifier, returnTo, iat: Date.now() };
		const txCookie = formatSetCookie(TX_COOKIE, await sealCookie(tx, env.cookieSecret), { maxAge: TX_MAX_AGE_S, secure });
		const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
		authUrl.searchParams.set("client_id", env.clientId);
		authUrl.searchParams.set("redirect_uri", env.redirectUri);
		authUrl.searchParams.set("response_type", "code");
		authUrl.searchParams.set("scope", SCOPES);
		authUrl.searchParams.set("access_type", "offline");
		authUrl.searchParams.set("prompt", "consent");
		authUrl.searchParams.set("state", state);
		authUrl.searchParams.set("code_challenge", challenge);
		authUrl.searchParams.set("code_challenge_method", "S256");
		return redirect(authUrl.toString(), [txCookie]);
	}

	if (route === "/callback" && req.method === "GET") {
		const err = url.searchParams.get("error");
		if (err) {
			emitObsLog("warn", "auth.login.denied", { route: "/api/auth/google/callback", method: "GET", status: 302, country: reqCountry(req), reason: "provider_error" });
			return redirect(`/?auth_error=${encodeURIComponent(err)}`, [clearTx]);
		}
		const code = url.searchParams.get("code");
		const state = url.searchParams.get("state");
		const tx = await unsealCookie<OAuthTx>(cookies[TX_COOKIE], env.cookieSecret);
		if (!code || !state || !tx || tx.state !== state || Date.now() - tx.iat > TX_MAX_AGE_S * 1000) {
			emitObsLog("warn", "auth.login.denied", { route: "/api/auth/google/callback", method: "GET", status: 400, country: reqCountry(req), reason: "invalid_state" });
			return json({ error: "Invalid or expired OAuth state" }, 400, [clearTx]);
		}
		const tokenRes = await fetchImpl("https://oauth2.googleapis.com/token", {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: new URLSearchParams({
				code,
				client_id: env.clientId,
				client_secret: env.clientSecret,
				redirect_uri: env.redirectUri,
				grant_type: "authorization_code",
				code_verifier: tx.verifier,
			}).toString(),
		});
		if (!tokenRes.ok) {
			emitObsLog("warn", "auth.login.denied", { route: "/api/auth/google/callback", method: "GET", status: tokenRes.status, country: reqCountry(req), reason: "token_exchange_failed" });
			return redirect("/?auth_error=token_exchange_failed", [clearTx]);
		}
		const tok = await tokenRes.json() as { access_token?: string; refresh_token?: string };
		if (!tok.access_token) return redirect("/?auth_error=missing_access_token", [clearTx]);
		const infoRes = await fetchImpl("https://openidconnect.googleapis.com/v1/userinfo", {
			headers: { authorization: `Bearer ${tok.access_token}` },
		});
		if (!infoRes.ok) {
			emitObsLog("warn", "auth.login.denied", { route: "/api/auth/google/callback", method: "GET", status: infoRes.status, country: reqCountry(req), reason: "userinfo_failed" });
			return redirect("/?auth_error=userinfo_failed", [clearTx]);
		}
		const info = await infoRes.json() as { sub?: string; email?: string; email_verified?: boolean; name?: string; picture?: string };
		if (!info.sub || !info.email) return redirect("/?auth_error=invalid_userinfo", [clearTx]);
		if (info.email_verified === false) {
			emitObsLog("warn", "auth.login.denied", { route: "/api/auth/google/callback", method: "GET", status: 302, country: reqCountry(req), reason: "email_not_verified" });
			return redirect("/?auth_error=email_not_verified", [clearTx]);
		}
		const existing = await unsealCookie<AuthSession>(cookies[AUTH_COOKIE], env.cookieSecret);
		// Only reuse an existing refresh token when it belongs to the exact same Google account (sub).
		const refreshToken = tok.refresh_token || (existing && existing.sub === info.sub ? existing.refreshToken : undefined);
		if (!refreshToken) {
			emitObsLog("warn", "auth.login.denied", { route: "/api/auth/google/callback", method: "GET", status: 302, country: reqCountry(req), reason: "no_refresh_token" });
			return redirect("/?auth_error=no_refresh_token", [clearTx]);
		}
		const session: AuthSession = {
			refreshToken,
			sub: info.sub,
			email: info.email,
			emailVerified: info.email_verified === true,
			name: info.name || info.email,
			...(info.picture ? { picture: info.picture } : {}),
			iat: Date.now(),
		};
		const authCookie = formatSetCookie(AUTH_COOKIE, await sealCookie(session, env.cookieSecret), { maxAge: AUTH_MAX_AGE_S, secure });
		await tryLogAccess(db, req, env.cookieSecret, session, "sign_in");
		emitObsLog("info", "auth.login.ok", { route: "/api/auth/google/callback", method: "GET", status: 302, country: reqCountry(req) });
		return redirect(safeReturnTo(tx.returnTo), [clearTx, authCookie]);
	}

	if (route === "/token" && req.method === "POST") {
		const session = await unsealCookie<AuthSession>(cookies[AUTH_COOKIE], env.cookieSecret);
		if (!session?.refreshToken) {
			emitObsLog("warn", "auth.token.denied", { route: "/api/auth/google/token", method: "POST", status: 401, country: reqCountry(req), reason: "invalid_cookie" });
			return json({ error: "Not signed in" }, 401, [clearAuth]);
		}
		const res = await fetchImpl("https://oauth2.googleapis.com/token", {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: new URLSearchParams({
				client_id: env.clientId,
				client_secret: env.clientSecret,
				refresh_token: session.refreshToken,
				grant_type: "refresh_token",
			}).toString(),
		});
		if (!res.ok) {
			const invalid = res.status === 400 || res.status === 401;
			emitObsLog(invalid ? "warn" : "error", "auth.token.denied", { route: "/api/auth/google/token", method: "POST", status: res.status, country: reqCountry(req), reason: invalid ? "google_invalid_grant" : "google_upstream_error" });
			return json({ error: invalid ? "Session expired; sign in again" : "Token refresh failed" }, invalid ? 401 : 502, invalid ? [clearAuth] : []);
		}
		const body = await res.json() as { access_token?: string; expires_in?: number };
		if (!body.access_token) return json({ error: "Missing access token from Google" }, 502);
		await tryLogAccess(db, req, env.cookieSecret, session, "token_refresh");
		return json({ accessToken: body.access_token, expiresIn: body.expires_in ?? 3600, user: publicUser(session) });
	}

	if (route === "/logout" && req.method === "POST") {
		const session = await unsealCookie<AuthSession>(cookies[AUTH_COOKIE], env.cookieSecret);
		if (session?.refreshToken) {
			await tryLogAccess(db, req, env.cookieSecret, session, "sign_out");
			if (db) await removePresenceForUser(db, session.sub).catch(() => {});
			emitObsLog("info", "auth.logout", { route: "/api/auth/google/logout", method: "POST", status: 200, country: reqCountry(req) });
			await fetchImpl("https://oauth2.googleapis.com/revoke", {
				method: "POST",
				headers: { "content-type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ token: session.refreshToken }).toString(),
			}).catch(() => {});
		}
		return json({ ok: true }, 200, [clearAuth, clearTx]);
	}

	return json({ error: "Not found" }, 404);
}
