// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Browser client for /api/auth/google/*. Access tokens live strictly in module
// RAM (never in localStorage, sessionStorage, Linux guest memory, or snapshots).

export interface AuthUser {
	sub: string;
	email: string;
	name: string;
	picture?: string;
}

export interface AuthStatus {
	configured: boolean;
	signedIn: boolean;
	user?: AuthUser;
}

let cachedToken: { accessToken: string; expiresAt: number; user: AuthUser } | null = null;
let inflightRefresh: Promise<{ accessToken: string; user: AuthUser }> | null = null;

/** Query whether Google OAuth is configured on this server and whether this browser has a valid cookie. */
export async function fetchAuthStatus(): Promise<AuthStatus> {
	try {
		const res = await fetch("/api/auth/google/status", { credentials: "same-origin", cache: "no-store" });
		if (!res.ok) return { configured: false, signedIn: false };
		const body = await res.json() as Partial<AuthStatus>;
		return {
			configured: Boolean(body.configured),
			signedIn: Boolean(body.signedIn),
			...(body.user ? { user: body.user } : {}),
		};
	} catch {
		return { configured: false, signedIn: false };
	}
}

/** Return a valid short-lived Google access token from RAM, refreshing through the HttpOnly cookie when needed. */
export async function getAccessToken(opts: { forceRefresh?: boolean } = {}): Promise<{ accessToken: string; user: AuthUser }> {
	const now = Date.now();
	if (!opts.forceRefresh && cachedToken && cachedToken.expiresAt - now > 60_000) {
		return { accessToken: cachedToken.accessToken, user: cachedToken.user };
	}
	if (inflightRefresh) return inflightRefresh;
	inflightRefresh = (async () => {
		const res = await fetch("/api/auth/google/token", {
			method: "POST",
			credentials: "same-origin",
			cache: "no-store",
		});
		if (!res.ok) {
			cachedToken = null;
			const text = await res.text().catch(() => "");
			throw new Error(res.status === 401 ? "Session expired; please sign in again" : `Token refresh failed (${res.status}): ${text}`);
		}
		const body = await res.json() as { accessToken: string; expiresIn?: number; user: AuthUser };
		cachedToken = {
			accessToken: body.accessToken,
			expiresAt: Date.now() + (body.expiresIn ?? 3600) * 1000,
			user: body.user,
		};
		return { accessToken: cachedToken.accessToken, user: cachedToken.user };
	})();
	try {
		return await inflightRefresh;
	} finally {
		inflightRefresh = null;
	}
}

/** Full-page OAuth 2.0 + PKCE redirect (compatible with COOP: same-origin). */
export function startGoogleLogin(returnTo: string = location.pathname + location.search): void {
	const target = returnTo.startsWith("/") && !returnTo.startsWith("//") ? returnTo : "/";
	location.assign(`/api/auth/google/start?returnTo=${encodeURIComponent(target)}`);
}

/** Drop the in-memory access token without calling the server. */
export function clearAccessToken(): void {
	cachedToken = null;
}

/** Clear the server HttpOnly auth cookie, revoke the refresh token, and wipe in-memory token. */
export async function logoutGoogle(): Promise<void> {
	cachedToken = null;
	await fetch("/api/auth/google/logout", {
		method: "POST",
		credentials: "same-origin",
		cache: "no-store",
	}).catch(() => {});
}
