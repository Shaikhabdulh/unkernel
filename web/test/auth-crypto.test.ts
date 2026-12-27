// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for stateless Google OAuth PKCE cookie crypto and route handler.
//   node --test web/test/auth-crypto.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import {
	createPkcePair, createState, formatSetCookie, parseCookies, readAuthEnv,
	safeReturnTo, sealCookie, unsealCookie, type AuthEnv, type AuthSession,
} from "../server/auth-crypto.ts";
import { handleGoogleAuth } from "../server/auth-google-handler.ts";

const HEX_SECRET = Buffer.from(Uint8Array.from({ length: 32 }, (_, i) => i)).toString("hex");
const env: AuthEnv = {
	clientId: "test-client.apps.googleusercontent.com",
	clientSecret: "test-secret",
	redirectUri: "https://example.test/api/auth/google/callback",
	cookieSecret: new Uint8Array(Buffer.from(HEX_SECRET, "hex")),
};

const sampleSession: AuthSession = {
	refreshToken: "1//0gTEST_REFRESH_TOKEN",
	sub: "1234567890",
	email: "alice@example.test",
	name: "Alice Example",
	picture: "https://example.test/pic.png",
	iat: 1766810000000,
};

test("sealCookie and unsealCookie round-trip AuthSession", async () => {
	const token = await sealCookie(sampleSession, env.cookieSecret);
	assert.ok(token.startsWith("v1."));
	assert.ok(!token.includes("1//0gTEST_REFRESH_TOKEN"));
	const decoded = await unsealCookie<AuthSession>(token, env.cookieSecret);
	assert.deepEqual(decoded, sampleSession);
});

test("unsealCookie returns null for tampered, wrong-version, truncated, or wrong-key tokens", async () => {
	const token = await sealCookie(sampleSession, env.cookieSecret);
	const parts = token.split(".");
	assert.equal(parts.length, 4);
	// Tamper ciphertext (flip first char so real data bits change, not trailing base64url pad bits)
	const badCt = `${parts[0]}.${parts[1]}.${parts[2]}.${parts[3]!.startsWith("A") ? "B" : "A"}${parts[3]!.slice(1)}`;
	assert.equal(await unsealCookie(badCt, env.cookieSecret), null);
	// Tamper tag (flip first char so real data bits change, not trailing base64url pad bits)
	const badTag = `${parts[0]}.${parts[1]}.${parts[2]!.startsWith("A") ? "B" : "A"}${parts[2]!.slice(1)}.${parts[3]}`;
	assert.equal(await unsealCookie(badTag, env.cookieSecret), null);
	// Wrong version
	assert.equal(await unsealCookie(`v2.${parts[1]}.${parts[2]}.${parts[3]}`, env.cookieSecret), null);
	// Truncated / empty / undefined
	assert.equal(await unsealCookie("v1.abc.def", env.cookieSecret), null);
	assert.equal(await unsealCookie("", env.cookieSecret), null);
	assert.equal(await unsealCookie(undefined, env.cookieSecret), null);
	// Wrong secret
	const other = new Uint8Array(32);
	other.fill(0xab);
	assert.equal(await unsealCookie(token, other), null);
});

test("createPkcePair produces valid S256 verifier and challenge", async () => {
	const { verifier, challenge } = await createPkcePair();
	assert.ok(verifier.length >= 43 && verifier.length <= 128);
	assert.match(verifier, /^[A-Za-z0-9_-]+$/);
	assert.match(challenge, /^[A-Za-z0-9_-]+$/);
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
	const expected = Buffer.from(digest).toString("base64url");
	assert.equal(challenge, expected);
	assert.ok(createState().length >= 43);
});

test("readAuthEnv accepts 64-hex and 32-byte base64url secrets and rejects incomplete envs", () => {
	assert.equal(readAuthEnv({}), null);
	assert.equal(readAuthEnv({ GOOGLE_CLIENT_ID: "a", GOOGLE_CLIENT_SECRET: "b", GOOGLE_REDIRECT_URI: "https://x/cb", SESSION_COOKIE_SECRET: "too-short" }), null);
	const parsedHex = readAuthEnv({
		GOOGLE_CLIENT_ID: "a",
		GOOGLE_CLIENT_SECRET: "b",
		GOOGLE_REDIRECT_URI: "https://x/cb",
		SESSION_COOKIE_SECRET: HEX_SECRET,
	});
	assert.ok(parsedHex);
	assert.equal(parsedHex.cookieSecret.byteLength, 32);
	const b64u = Buffer.from(HEX_SECRET, "hex").toString("base64url");
	const parsedB64 = readAuthEnv({
		GOOGLE_CLIENT_ID: "a",
		GOOGLE_CLIENT_SECRET: "b",
		GOOGLE_REDIRECT_URI: "https://x/cb",
		SESSION_COOKIE_SECRET: b64u,
	});
	assert.ok(parsedB64);
	assert.deepEqual(parsedB64.cookieSecret, parsedHex.cookieSecret);
});

test("parseCookies and formatSetCookie handle edge cases", () => {
	assert.deepEqual(parseCookies(null), {});
	assert.deepEqual(parseCookies(""), {});
	assert.deepEqual(parseCookies("a=1; kw_auth=v1.x.y==; b=hello=world"), {
		a: "1",
		kw_auth: "v1.x.y==",
		b: "hello=world",
	});
	const hdr = formatSetCookie("kw_auth", "tok", { maxAge: 60, secure: true });
	assert.match(hdr, /^kw_auth=tok;/);
	assert.match(hdr, /HttpOnly/);
	assert.match(hdr, /Secure/);
	assert.match(hdr, /SameSite=Lax/);
	assert.match(hdr, /Max-Age=60/);
	assert.match(hdr, /Path=\//);
});

test("safeReturnTo allows only relative single-slash paths", () => {
	assert.equal(safeReturnTo("/"), "/");
	assert.equal(safeReturnTo("/?distro=alpine"), "/?distro=alpine");
	assert.equal(safeReturnTo("https://evil.com"), "/");
	assert.equal(safeReturnTo("//evil.com"), "/");
	assert.equal(safeReturnTo(""), "/");
	assert.equal(safeReturnTo(null), "/");
});

test("callback rejects mismatched or missing CSRF state without calling Google", async () => {
	let fetchCalls = 0;
	const fakeFetch: typeof fetch = async () => {
		fetchCalls++;
		return new Response("{}");
	};
	const tx = await sealCookie({ state: "expected-state", verifier: "v", returnTo: "/", iat: Date.now() }, env.cookieSecret);
	const res = await handleGoogleAuth(
		new Request("https://example.test/api/auth/google/callback?code=abc&state=wrong-state", {
			headers: { cookie: `kw_oauth_tx=${tx}` },
		}),
		env,
		fakeFetch,
	);
	assert.equal(res.status, 400);
	assert.equal(fetchCalls, 0);
	const setCookies = res.headers.getSetCookie();
	assert.ok(setCookies.some((c) => c.startsWith("kw_oauth_tx=;") && c.includes("Max-Age=0")));

	const resMissing = await handleGoogleAuth(
		new Request("https://example.test/api/auth/google/callback?code=abc&state=expected-state"),
		env,
		fakeFetch,
	);
	assert.equal(resMissing.status, 400);
	assert.equal(fetchCalls, 0);
});

test("POST /token with corrupted kw_auth cookie returns 401 and clears cookie", async () => {
	const res = await handleGoogleAuth(
		new Request("https://example.test/api/auth/google/token", {
			method: "POST",
			headers: { cookie: "kw_auth=v1.bad.bad.bad" },
		}),
		env,
		async () => { throw new Error("should not call fetch"); },
	);
	assert.equal(res.status, 401);
	const setCookies = res.headers.getSetCookie();
	assert.ok(setCookies.some((c) => c.startsWith("kw_auth=;") && c.includes("Max-Age=0")));
});

test("status reports unconfigured when env is null", async () => {
	const res = await handleGoogleAuth(new Request("https://example.test/api/auth/google/status"), null);
	assert.equal(res.status, 200);
	assert.deepEqual(await res.json(), { configured: false, signedIn: false });
});

test("start -> callback -> token -> logout full OAuth flow works cleanly", async () => {
	const startRes = await handleGoogleAuth(
		new Request("https://example.test/api/auth/google/start?returnTo=/?distro=alpine"),
		env,
	);
	assert.equal(startRes.status, 302);
	const loc = new URL(startRes.headers.get("location")!);
	assert.equal(loc.origin, "https://accounts.google.com");
	assert.equal(loc.searchParams.get("code_challenge_method"), "S256");
	assert.match(loc.searchParams.get("scope") ?? "", /drive\.appdata/);
	const state = loc.searchParams.get("state")!;
	const txCookie = startRes.headers.getSetCookie().find((c) => c.startsWith("kw_oauth_tx="))!.split(";")[0]!;

	const fakeFetch: typeof fetch = async (input, init) => {
		const url = String(input);
		if (url.includes("oauth2.googleapis.com/token")) {
			const body = String(init?.body ?? "");
			if (body.includes("grant_type=authorization_code")) {
				return Response.json({ access_token: "ya29.init", refresh_token: "1//ref1", expires_in: 3600 });
			}
			if (body.includes("grant_type=refresh_token")) {
				assert.match(body, /refresh_token=1%2F%2Fref1/);
				return Response.json({ access_token: "ya29.refreshed", expires_in: 3600 });
			}
		}
		if (url.includes("openidconnect.googleapis.com/v1/userinfo")) {
			return Response.json({ sub: "u1", email: "a@b.test", name: "Alice", picture: "https://x/p.png" });
		}
		if (url.includes("oauth2.googleapis.com/revoke")) {
			return new Response("", { status: 200 });
		}
		throw new Error(`unexpected fetch ${url}`);
	};

	const cbRes = await handleGoogleAuth(
		new Request(`https://example.test/api/auth/google/callback?code=c1&state=${encodeURIComponent(state)}`, {
			headers: { cookie: txCookie },
		}),
		env,
		fakeFetch,
	);
	assert.equal(cbRes.status, 302);
	assert.equal(cbRes.headers.get("location"), "/?distro=alpine");
	const authCookie = cbRes.headers.getSetCookie().find((c) => c.startsWith("kw_auth=") && !c.startsWith("kw_auth=;"))!.split(";")[0]!;

	const statusRes = await handleGoogleAuth(
		new Request("https://example.test/api/auth/google/status", { headers: { cookie: authCookie } }),
		env,
		fakeFetch,
	);
	const statusBody = await statusRes.json() as { configured: boolean; signedIn: boolean; user: { email: string } };
	assert.equal(statusBody.configured, true);
	assert.equal(statusBody.signedIn, true);
	assert.equal(statusBody.user.email, "a@b.test");

	const tokRes = await handleGoogleAuth(
		new Request("https://example.test/api/auth/google/token", {
			method: "POST",
			headers: { cookie: authCookie },
		}),
		env,
		fakeFetch,
	);
	assert.equal(tokRes.status, 200);
	const tokBody = await tokRes.json() as { accessToken: string; expiresIn: number };
	assert.equal(tokBody.accessToken, "ya29.refreshed");
	assert.equal(tokBody.expiresIn, 3600);

	const outRes = await handleGoogleAuth(
		new Request("https://example.test/api/auth/google/logout", {
			method: "POST",
			headers: { cookie: authCookie },
		}),
		env,
		fakeFetch,
	);
	assert.equal(outRes.status, 200);
	assert.ok(outRes.headers.getSetCookie().some((c) => c.startsWith("kw_auth=;") && c.includes("Max-Age=0")));
});

test("callback never reuses User A refresh token when Google omits refresh_token for User B", async () => {
	const existingCookie = formatSetCookie(
		"kw_auth",
		await sealCookie({ refreshToken: "1//ALICE_REFRESH", sub: "alice-sub", email: "alice@example.test", name: "Alice", iat: Date.now() }, env.cookieSecret),
		{ maxAge: 3600, secure: true },
	).split(";")[0]!;
	const txCookie = formatSetCookie(
		"kw_oauth_tx",
		await sealCookie({ state: "st-bob", verifier: "v-bob", returnTo: "/", iat: Date.now() }, env.cookieSecret),
		{ maxAge: 600, secure: true },
	).split(";")[0]!;

	const res = await handleGoogleAuth(
		new Request("https://example.test/api/auth/google/callback?code=bob-code&state=st-bob", {
			headers: { cookie: `${existingCookie}; ${txCookie}` },
		}),
		env,
		async (input) => {
			const url = String(input);
			if (url.includes("oauth2.googleapis.com/token")) {
				// Google omits refresh_token on re-auth
				return Response.json({ access_token: "ya29.bob", expires_in: 3600 });
			}
			if (url.includes("openidconnect.googleapis.com/v1/userinfo")) {
				return Response.json({ sub: "bob-sub", email: "bob@example.test", name: "Bob" });
			}
			throw new Error(`unexpected ${url}`);
		},
	);
	assert.equal(res.status, 302);
	assert.match(res.headers.get("location") ?? "", /auth_error=no_refresh_token/);
	assert.ok(!res.headers.getSetCookie().some((c) => c.startsWith("kw_auth=v1.")));
});
