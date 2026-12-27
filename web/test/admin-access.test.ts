// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for D1 access audit logging, read-only admin API, and /admin page.
// Executes the real SQL migration in Node's built-in SQLite (DatabaseSync).
//   node --test web/test/admin-access.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
	hashClientIp, isAdminSession, readAdminEmails, recordAccessEvent,
	type D1DatabaseLike, type D1PreparedStatementLike,
} from "../server/access-db.ts";
import { handleAdminApi } from "../server/admin-handler.ts";
import { handleAdminPage } from "../server/admin-page.ts";
import { formatSetCookie, sealCookie, type AuthEnv, type AuthSession } from "../server/auth-crypto.ts";
import { handleGoogleAuth } from "../server/auth-google-handler.ts";
import { handlePresence } from "../server/presence-handler.ts";
import { encodeQr, formatInfoBits, rsComputeEc } from "../server/qr.ts";
import { buildOtpAuthUri, decodeBase32, readAdminTotpConfig, totpAtStep, verifyTotpCode } from "../server/totp.ts";

const SCHEMA_SQL =
	readFileSync(path.join(import.meta.dirname, "../migrations/0001_access_log.sql"), "utf8")
	+ "\n"
	+ readFileSync(path.join(import.meta.dirname, "../migrations/0002_presence_and_2fa.sql"), "utf8")
	+ "\n"
	+ readFileSync(path.join(import.meta.dirname, "../migrations/0003_admin_2fa_enroll.sql"), "utf8")
	+ "\n"
	+ readFileSync(path.join(import.meta.dirname, "../migrations/0004_admin_2fa_recovery.sql"), "utf8");
// RFC 6238 Appendix B test vector key ("12345678901234567890" in Base32).
const TOTP_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const HEX_SECRET = Buffer.from(Uint8Array.from({ length: 32 }, (_, i) => i)).toString("hex");
const authEnv: AuthEnv = {
	clientId: "test-client.apps.googleusercontent.com",
	clientSecret: "test-secret",
	redirectUri: "https://example.test/api/auth/google/callback",
	cookieSecret: new Uint8Array(Buffer.from(HEX_SECRET, "hex")),
};

function makeSqliteD1(opts: { onQuery?: (sql: string) => void } = {}): { db: D1DatabaseLike; raw: DatabaseSync } {
	const raw = new DatabaseSync(":memory:");
	raw.exec("PRAGMA foreign_keys = ON;");
	raw.exec(SCHEMA_SQL);

	const bindParams = (sql: string, params: unknown[]): D1PreparedStatementLike => ({
		bind(...next: unknown[]) {
			return bindParams(sql, next);
		},
		async first<T = Record<string, unknown>>() {
			opts.onQuery?.(sql);
			const stmt = raw.prepare(sql);
			const row = stmt.get(...(params as (string | number | null)[])) as T | undefined;
			return row ?? null;
		},
		async all<T = Record<string, unknown>>() {
			opts.onQuery?.(sql);
			const stmt = raw.prepare(sql);
			const results = stmt.all(...(params as (string | number | null)[])) as T[];
			return { results };
		},
		async run() {
			opts.onQuery?.(sql);
			const stmt = raw.prepare(sql);
			const info = stmt.run(...(params as (string | number | null)[]));
			return { success: true, meta: { changes: Number(info.changes) } };
		},
	});

	const db: D1DatabaseLike = {
		prepare: (sql) => bindParams(sql, []),
		async batch(stmts) {
			raw.exec("BEGIN");
			try {
				const out = [];
				for (const s of stmts) out.push(await s.run());
				raw.exec("COMMIT");
				return out;
			} catch (e) {
				raw.exec("ROLLBACK");
				throw e;
			}
		},
	};
	return { db, raw };
}

async function authCookieFor(session: AuthSession): Promise<string> {
	return formatSetCookie("kw_auth", await sealCookie(session, authEnv.cookieSecret), { maxAge: 3600, secure: true }).split(";")[0]!;
}

const adminSession: AuthSession = {
	refreshToken: "1//ADMIN_REF",
	sub: "sub-admin",
	email: "owner@example.test",
	emailVerified: true,
	name: "Site Owner",
	iat: 1766810000000,
};

const userSession: AuthSession = {
	refreshToken: "1//USER_REF",
	sub: "sub-user",
	email: "bob@example.test",
	emailVerified: true,
	name: "Bob User",
	iat: 1766810000000,
};

test("readAdminEmails and isAdminSession fail closed and require verified email", () => {
	assert.equal(readAdminEmails({}).size, 0);
	assert.equal(readAdminEmails({ ADMIN_EMAILS: " ,  " }).size, 0);
	const admins = readAdminEmails({ ADMIN_EMAILS: " Owner@Example.Test , second@example.test " });
	assert.deepEqual([...admins].sort(), ["owner@example.test", "second@example.test"]);
	assert.equal(isAdminSession(adminSession, admins), true);
	assert.equal(isAdminSession({ ...adminSession, email: "OWNER@EXAMPLE.TEST" }, admins), true);
	assert.equal(isAdminSession({ ...adminSession, emailVerified: false }, admins), false);
	assert.equal(isAdminSession({ ...adminSession, emailVerified: undefined }, admins), false);
	assert.equal(isAdminSession(userSession, admins), false);
	assert.equal(isAdminSession(adminSession, new Set()), false);
	assert.equal(isAdminSession(null, admins), false);
});

test("hashClientIp produces stable HMAC hex without exposing raw IP", async () => {
	const reqA = new Request("https://example.test/", { headers: { "cf-connecting-ip": "203.0.113.42" } });
	const reqB = new Request("https://example.test/", { headers: { "x-forwarded-for": "203.0.113.42, 10.0.0.1" } });
	const reqC = new Request("https://example.test/", { headers: { "cf-connecting-ip": "198.51.100.7" } });
	const reqNone = new Request("https://example.test/");
	const hA = await hashClientIp(reqA, authEnv.cookieSecret);
	const hB = await hashClientIp(reqB, authEnv.cookieSecret);
	const hC = await hashClientIp(reqC, authEnv.cookieSecret);
	assert.ok(hA && /^[0-9a-f]{16}$/.test(hA));
	assert.equal(hA, hB);
	assert.notEqual(hA, hC);
	assert.ok(!hA.includes("203.0.113"));
	assert.equal(await hashClientIp(reqNone, authEnv.cookieSecret), null);
});

test("recordAccessEvent persists users and events accurately in SQLite", async () => {
	const { db, raw } = makeSqliteD1();
	try {
		await recordAccessEvent(db, {
			sub: "u1", email: "alice@example.test", name: "Alice", picture: "https://x/a.png",
			event: "sign_in", at: 1000, country: "US", ipHash: "0123456789abcdef", userAgent: "Browser/1",
		});
		await recordAccessEvent(db, {
			sub: "u1", email: "alice@example.test", name: "Alice Updated",
			event: "token_refresh", at: 2000, country: "IN", ipHash: "fedcba9876543210", userAgent: "Browser/2",
		});
		await recordAccessEvent(db, {
			sub: "u1", email: "alice@example.test", name: "Alice Updated",
			event: "sign_in", at: 3000, country: "IN", ipHash: "fedcba9876543210", userAgent: "Browser/2",
		});
		await recordAccessEvent(db, {
			sub: "u1", email: "alice@example.test", name: "Alice Updated",
			event: "sign_out", at: 4000, country: "IN", ipHash: "fedcba9876543210", userAgent: "Browser/2",
		});

		const user = raw.prepare("SELECT * FROM users WHERE sub = 'u1'").get() as Record<string, unknown>;
		assert.equal(user.name, "Alice Updated");
		assert.equal(user.first_seen_at, 1000);
		assert.equal(user.last_seen_at, 4000);
		assert.equal(user.sign_in_count, 2);
		assert.equal(user.refresh_count, 1);
		assert.equal(user.last_event, "sign_out");
		assert.equal(user.last_country, "IN");
		assert.equal(user.last_ip_hash, "fedcba9876543210");
		const events = raw.prepare("SELECT event, at FROM access_events ORDER BY at ASC").all() as Array<{ event: string; at: number }>;
		assert.deepEqual(events.map((e) => e.event), ["sign_in", "token_refresh", "sign_in", "sign_out"]);
	} finally {
		raw.close();
	}
});

test("handleGoogleAuth logs sign_in, token_refresh, sign_out, rejects email_verified=false, and survives D1 errors", async () => {
	const { db, raw } = makeSqliteD1();
	try {
		const fakeFetch: typeof fetch = async (input, init) => {
			const url = String(input);
			if (url.includes("oauth2.googleapis.com/token")) {
				const body = String(init?.body ?? "");
				if (body.includes("authorization_code")) return Response.json({ access_token: "ya29.1", refresh_token: "1//r1" });
				return Response.json({ access_token: "ya29.2", expires_in: 3600 });
			}
			if (url.includes("openidconnect.googleapis.com/v1/userinfo")) {
				return Response.json({ sub: "u-log", email: "log@example.test", email_verified: true, name: "Logger" });
			}
			if (url.includes("oauth2.googleapis.com/revoke")) return new Response("", { status: 200 });
			throw new Error(`unexpected ${url}`);
		};

		const tx = await sealCookie({ state: "st1", verifier: "v1", returnTo: "/", iat: Date.now() }, authEnv.cookieSecret);
		const cbRes = await handleGoogleAuth(
			new Request("https://example.test/api/auth/google/callback?code=c1&state=st1", {
				headers: { cookie: `kw_oauth_tx=${tx}`, "cf-connecting-ip": "192.0.2.99", "cf-ipcountry": "in", "user-agent": "TestUA/1" },
			}),
			authEnv,
			fakeFetch,
			db,
		);
		assert.equal(cbRes.status, 302);
		const cookie = cbRes.headers.getSetCookie().find((c) => c.startsWith("kw_auth=v1."))!.split(";")[0]!;

		await handleGoogleAuth(
			new Request("https://example.test/api/auth/google/token", { method: "POST", headers: { cookie } }),
			authEnv,
			fakeFetch,
			db,
		);
		await handleGoogleAuth(
			new Request("https://example.test/api/auth/google/logout", { method: "POST", headers: { cookie } }),
			authEnv,
			fakeFetch,
			db,
		);

		const evs = raw.prepare("SELECT event, country, ip_hash FROM access_events ORDER BY id ASC").all() as Array<Record<string, unknown>>;
		assert.deepEqual(evs.map((e) => e.event), ["sign_in", "token_refresh", "sign_out"]);
		assert.equal(evs[0]!.country, "IN");
		assert.match(String(evs[0]!.ip_hash), /^[0-9a-f]{16}$/);
		assert.ok(!JSON.stringify(evs).includes("192.0.2.99"));
		assert.ok(!JSON.stringify(evs).includes("1//r1"));

		// Reject explicit email_verified === false
		const txUnv = await sealCookie({ state: "st2", verifier: "v2", returnTo: "/", iat: Date.now() }, authEnv.cookieSecret);
		const unvRes = await handleGoogleAuth(
			new Request("https://example.test/api/auth/google/callback?code=c2&state=st2", { headers: { cookie: `kw_oauth_tx=${txUnv}` } }),
			authEnv,
			async (input) => String(input).includes("userinfo")
				? Response.json({ sub: "u-bad", email: "owner@example.test", email_verified: false, name: "Fake" })
				: Response.json({ access_token: "ya29.x", refresh_token: "1//rx" }),
			db,
		);
		assert.equal(unvRes.status, 302);
		assert.match(unvRes.headers.get("location") ?? "", /auth_error=email_not_verified/);

		// D1 error must not block login
		const brokenDb: D1DatabaseLike = {
			prepare() { throw new Error("D1 unavailable"); },
		};
		const txBreak = await sealCookie({ state: "st3", verifier: "v3", returnTo: "/", iat: Date.now() }, authEnv.cookieSecret);
		const okRes = await handleGoogleAuth(
			new Request("https://example.test/api/auth/google/callback?code=c3&state=st3", { headers: { cookie: `kw_oauth_tx=${txBreak}` } }),
			authEnv,
			fakeFetch,
			brokenDb,
		);
		assert.equal(okRes.status, 302);
		assert.equal(okRes.headers.get("location"), "/");
	} finally {
		raw.close();
	}
});

test("handleAdminApi enforces auth, ADMIN_EMAILS fail-closed, and GET-only read-only access", async () => {
	const executedSql: string[] = [];
	const { db, raw } = makeSqliteD1({ onQuery: (sql) => executedSql.push(sql.trim()) });
	try {
		const admins = readAdminEmails({ ADMIN_EMAILS: "owner@example.test" });
		const adminCookie = await authCookieFor(adminSession);
		const userCookie = await authCookieFor(userSession);

		// Unconfigured OAuth -> 503
		assert.equal((await handleAdminApi(new Request("https://example.test/api/admin/overview"), null, admins, db)).status, 503);
		// Unsigned -> 401
		assert.equal((await handleAdminApi(new Request("https://example.test/api/admin/overview"), authEnv, admins, db)).status, 401);
		// Empty ADMIN_EMAILS -> 403
		assert.equal((await handleAdminApi(new Request("https://example.test/api/admin/overview", { headers: { cookie: adminCookie } }), authEnv, new Set(), db)).status, 403);
		// Non-admin -> 403
		assert.equal((await handleAdminApi(new Request("https://example.test/api/admin/overview", { headers: { cookie: userCookie } }), authEnv, admins, db)).status, 403);
		// Non-GET -> 405
		for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
			const res = await handleAdminApi(
				new Request("https://example.test/api/admin/users", { method, headers: { cookie: adminCookie } }),
				authEnv,
				admins,
				db,
			);
			assert.equal(res.status, 405);
			assert.equal(res.headers.get("allow"), "GET");
		}
		assert.equal(executedSql.length, 0);

		// Missing DB binding -> overview returns dbBound:false, users/events return 503
		const noDbOverview = await handleAdminApi(new Request("https://example.test/api/admin/overview", { headers: { cookie: adminCookie } }), authEnv, admins, null);
		assert.equal(noDbOverview.status, 200);
		assert.equal((await noDbOverview.json() as { dbBound: boolean }).dbBound, false);
		assert.equal((await handleAdminApi(new Request("https://example.test/api/admin/users", { headers: { cookie: adminCookie } }), authEnv, admins, null)).status, 503);
		assert.equal((await handleAdminApi(new Request("https://example.test/api/admin/events", { headers: { cookie: adminCookie } }), authEnv, admins, null)).status, 503);

		// Seed rows directly and verify API queries are strictly SELECT-only
		const now = 100 * 86400_000;
		await recordAccessEvent(db, { sub: "u1", email: "alice%1@example.test", name: "Alice_One", event: "sign_in", at: now - 3600_000, country: "US", ipHash: "aaaa1111bbbb2222", userAgent: "UA1" });
		await recordAccessEvent(db, { sub: "u1", email: "alice%1@example.test", name: "Alice_One", event: "token_refresh", at: now - 1000_000, country: "US", ipHash: "aaaa1111bbbb2222", userAgent: "UA1" });
		await recordAccessEvent(db, { sub: "u2", email: "bob@example.test", name: "Bob Two", event: "sign_in", at: now - 3 * 86400_000, country: "GB", ipHash: "cccc3333dddd4444", userAgent: "UA2" });
		await recordAccessEvent(db, { sub: "u3", email: "carol@example.test", name: "Carol", event: "sign_in", at: now - 40 * 86400_000, country: "DE", ipHash: "eeee5555ffff6666", userAgent: "UA3" });

		executedSql.length = 0;

		const ovRes = await handleAdminApi(
			new Request("https://example.test/api/admin/overview", { headers: { cookie: adminCookie } }),
			authEnv,
			admins,
			db,
			now,
		);
		assert.equal(ovRes.status, 200);
		assert.equal(ovRes.headers.get("cache-control"), "no-store");
		const ov = await ovRes.json() as {
			dbBound: boolean;
			totals: Record<string, number>;
			live: { total: number; signedIn: number; guests: number; tabs: number; windowMs: number };
			hourly: unknown[];
			countries: Array<{ country: string; count: number }>;
		};
		assert.equal(ov.dbBound, true);
		assert.deepEqual(ov.totals, { users: 3, active24h: 1, active7d: 2, active30d: 2, signIns24h: 1, refreshes24h: 1, signOuts24h: 0 });
		assert.deepEqual(ov.live, { total: 0, signedIn: 0, guests: 0, tabs: 0, windowMs: 300_000 });
		assert.equal(ov.hourly.length, 24);
		assert.equal(ov.countries[0]?.country, "DE");

		// LIKE wildcard escaping for '%' and '_'
		const searchRes = await handleAdminApi(
			new Request("https://example.test/api/admin/users?q=%251&sort=invalid&limit=500", { headers: { cookie: adminCookie } }),
			authEnv,
			admins,
			db,
			now,
		);
		assert.equal(searchRes.status, 200);
		const searchBody = await searchRes.json() as { total: number; limit: number; users: Array<{ sub: string; email: string }> };
		assert.equal(searchBody.total, 1);
		assert.equal(searchBody.limit, 100);
		assert.equal(searchBody.users[0]!.sub, "u1");

		// Events filter + invalid event returns 400
		const badEv = await handleAdminApi(
			new Request("https://example.test/api/admin/events?event=drop_table", { headers: { cookie: adminCookie } }),
			authEnv,
			admins,
			db,
			now,
		);
		assert.equal(badEv.status, 400);

		const evRes = await handleAdminApi(
			new Request("https://example.test/api/admin/events?event=token_refresh&sub=u1", { headers: { cookie: adminCookie } }),
			authEnv,
			admins,
			db,
			now,
		);
		assert.equal(evRes.status, 200);
		const evBody = await evRes.json() as { total: number; events: Array<{ event: string; email: string }> };
		assert.equal(evBody.total, 1);
		assert.equal(evBody.events[0]!.email, "alice%1@example.test");

		// Confirm every single statement issued by handleAdminApi was a SELECT
		assert.ok(executedSql.length > 0);
		for (const sql of executedSql) {
			assert.match(sql, /^SELECT\b/i, `expected read-only SELECT, got: ${sql}`);
		}
	} finally {
		raw.close();
	}
});

test("handleAdminPage gates access, escapes HTML, and ships nonce CSP without innerHTML", async () => {
	const admins = readAdminEmails({ ADMIN_EMAILS: "owner@example.test" });
	assert.equal((await handleAdminPage(new Request("https://example.test/admin"), null, admins)).status, 503);
	assert.equal((await handleAdminPage(new Request("https://example.test/admin"), authEnv, new Set())).status, 403);

	const anonRes = await handleAdminPage(new Request("https://example.test/admin"), authEnv, admins);
	assert.equal(anonRes.status, 401);
	assert.match(await anonRes.text(), /\/api\/auth\/google\/start\?returnTo=%2Fadmin/);

	const bobCookie = await authCookieFor(userSession);
	const denyRes = await handleAdminPage(new Request("https://example.test/admin", { headers: { cookie: bobCookie } }), authEnv, admins);
	assert.equal(denyRes.status, 403);

	const xssAdminCookie = await authCookieFor({ ...adminSession, name: "<img src=x onerror=alert(1)>" });
	const okRes = await handleAdminPage(new Request("https://example.test/admin", { headers: { cookie: xssAdminCookie } }), authEnv, admins);
	assert.equal(okRes.status, 200);
	assert.equal(okRes.headers.get("cache-control"), "no-store");
	assert.equal(okRes.headers.get("x-frame-options"), "DENY");
	assert.match(okRes.headers.get("content-security-policy") ?? "", /script-src 'nonce-[A-Za-z0-9_-]+'/);
	const html = await okRes.text();
	assert.match(html, /SELECT-only/i);
	assert.ok(!html.includes("<img src=x onerror=alert(1)>"));
	assert.ok(!html.includes("innerHTML"));
});

test("totp verifies RFC 6238 vector, allows +/-1 step drift, and rejects replays", async () => {
	const cfg = readAdminTotpConfig({ ADMIN_TOTP_SECRET: TOTP_BASE32 });
	assert.equal(cfg.configured, true);
	assert.ok(cfg.key && cfg.key.byteLength === 20);
	assert.equal(readAdminTotpConfig({}).configured, false);
	const bad = readAdminTotpConfig({ ADMIN_TOTP_SECRET: "not-base32!!!" });
	assert.equal(bad.configured, true);
	assert.equal(bad.key, null);

	// RFC 6238 SHA-1 vector at t=59s -> step 1 -> 287082
	const key = decodeBase32(TOTP_BASE32)!;
	const code = await totpAtStep(key, 1);
	assert.equal(code, "287082");
	const ok = await verifyTotpCode(key, code, 59_000, -1);
	assert.deepEqual(ok, { ok: true, step: 1 });
	// Replay of the exact same step is rejected.
	assert.deepEqual(await verifyTotpCode(key, code, 59_000, 1), { ok: false });
	// +1 step drift (t=30s -> step 1) accepted.
	assert.deepEqual(await verifyTotpCode(key, code, 30_000, -1), { ok: true, step: 1 });
	// +2 step drift rejected.
	assert.deepEqual(await verifyTotpCode(key, code, 150_000, -1), { ok: false });
});

test("presence heartbeat counts unique live users and guests and cleans up on leave/prune", async () => {
	const { db, raw } = makeSqliteD1();
	try {
		const now = 10 * 3_600_000;
		const bobCookie = await authCookieFor(userSession);
		// Cross-origin rejected
		const xOrig = await handlePresence(
			new Request("https://example.test/api/presence", {
				method: "POST",
				headers: { origin: "https://evil.test", "content-type": "application/json" },
				body: JSON.stringify({ sid: "sess_1234567890abcdef" }),
			}),
			authEnv,
			db,
			now,
		);
		assert.equal(xOrig.status, 403);
		// Same signed-in user across 2 tabs counts as 1 live user (2 tabs)
		for (const sid of ["tab_a_1234567890ab", "tab_b_1234567890ab"]) {
			const res = await handlePresence(
				new Request("https://example.test/api/presence", {
					method: "POST",
					headers: { cookie: bobCookie, "cf-ipcountry": "IN", "content-type": "application/json" },
					body: JSON.stringify({ sid, userSub: "spoofed" }),
				}),
				authEnv,
				db,
				now,
			);
			assert.equal(res.status, 204);
		}
		// 1 anonymous guest + 1 stale row (>1h old)
		await handlePresence(
			new Request("https://example.test/api/presence", {
				method: "POST",
				headers: { "cf-ipcountry": "US", "content-type": "application/json" },
				body: JSON.stringify({ sid: "guest_1234567890ab" }),
			}),
			authEnv,
			db,
			now - 60_000,
		);
		await handlePresence(
			new Request("https://example.test/api/presence", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ sid: "stale_1234567890ab" }),
			}),
			authEnv,
			db,
			now - 2 * 3_600_000,
		);
		await recordAccessEvent(db, {
			sub: userSession.sub, email: userSession.email, name: userSession.name,
			event: "sign_in", at: now - 10_000, country: "IN", ipHash: "1111222233334444", userAgent: "Chrome/159",
		});

		const admins = readAdminEmails({ ADMIN_EMAILS: "owner@example.test" });
		const adminCookie = await authCookieFor(adminSession);
		const ov = await (await handleAdminApi(
			new Request("https://example.test/api/admin/overview", { headers: { cookie: adminCookie } }),
			authEnv, admins, db, now,
		)).json() as { live: { total: number; signedIn: number; guests: number; tabs: number } };
		assert.deepEqual(ov.live, { total: 2, signedIn: 1, guests: 1, tabs: 3, windowMs: 300_000 });

		const usersBody = await (await handleAdminApi(
			new Request("https://example.test/api/admin/users", { headers: { cookie: adminCookie } }),
			authEnv, admins, db, now,
		)).json() as { users: Array<{ sub: string; online: boolean }> };
		assert.equal(usersBody.users.find((u) => u.sub === userSession.sub)?.online, true);

		// Verify body userSub was ignored (stored sub-user, never "spoofed")
		const spoofed = raw.prepare("SELECT * FROM presence WHERE user_sub = 'spoofed'").all();
		assert.equal(spoofed.length, 0);

		// Leave removes guest row immediately; prune removes stale row
		await handlePresence(
			new Request("https://example.test/api/presence", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ sid: "guest_1234567890ab", leave: true }),
			}),
			authEnv, db, now,
		);
		await handlePresence(
			new Request("https://example.test/api/presence", {
				method: "POST",
				headers: { cookie: bobCookie, "content-type": "application/json" },
				body: JSON.stringify({ sid: "tab_a_1234567890ab" }),
			}),
			authEnv, db, now + 1000, { prune: true },
		);
		const leftRows = raw.prepare("SELECT session_id FROM presence ORDER BY session_id").all() as Array<{ session_id: string }>;
		assert.deepEqual(leftRows.map((r) => r.session_id), ["tab_a_1234567890ab", "tab_b_1234567890ab"]);
	} finally {
		raw.close();
	}
});

test("admin 2FA gates /admin and /api/admin, resists CSRF/replays, locks after 5 fails, and supports lock", async () => {
	const { db, raw } = makeSqliteD1();
	try {
		const admins = readAdminEmails({ ADMIN_EMAILS: "owner@example.test" });
		const adminCookie = await authCookieFor(adminSession);
		const bobCookie = await authCookieFor(userSession);
		const totp = readAdminTotpConfig({ ADMIN_TOTP_SECRET: TOTP_BASE32 });
		const now = 1_766_810_000_000;
		const validCode = await totpAtStep(totp.key!, Math.floor(now / 1000 / 30));

		// Malformed secret fails closed with 503
		const badTotp = readAdminTotpConfig({ ADMIN_TOTP_SECRET: "!!!" });
		assert.equal((await handleAdminPage(new Request("https://example.test/admin", { headers: { cookie: adminCookie } }), authEnv, admins, now, badTotp)).status, 503);
		assert.equal((await handleAdminApi(new Request("https://example.test/api/admin/overview", { headers: { cookie: adminCookie } }), authEnv, admins, db, now, badTotp)).status, 503);

		// Before 2FA: /admin shows verification screen; /api/admin returns 403 2fa_required
		const gateRes = await handleAdminPage(new Request("https://example.test/admin", { headers: { cookie: adminCookie } }), authEnv, admins, now, totp);
		assert.equal(gateRes.status, 200);
		assert.match(await gateRes.text(), /totp-code/);
		const apiBlocked = await handleAdminApi(new Request("https://example.test/api/admin/overview", { headers: { cookie: adminCookie } }), authEnv, admins, db, now, totp);
		assert.equal(apiBlocked.status, 403);
		assert.equal((await apiBlocked.json() as { code: string }).code, "2fa_required");

		// Cross-origin POST rejected
		const csrf = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/verify", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://evil.test", "content-type": "application/json" },
				body: JSON.stringify({ code: validCode }),
			}),
			authEnv, admins, db, now, totp,
		);
		assert.equal(csrf.status, 403);

		// Valid code unlocks kw_admin_2fa cookie (SameSite=Strict, HttpOnly, Secure)
		const verifyRes = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/verify", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ code: validCode }),
			}),
			authEnv, admins, db, now, totp,
		);
		assert.equal(verifyRes.status, 200);
		const setCookie = verifyRes.headers.getSetCookie().find((c) => c.startsWith("kw_admin_2fa="))!;
		assert.match(setCookie, /HttpOnly/);
		assert.match(setCookie, /Secure/);
		assert.match(setCookie, /SameSite=Strict/);
		const twoFaCookie = setCookie.split(";")[0]!;

		// Replaying the same code fails
		const replay = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/verify", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ code: validCode }),
			}),
			authEnv, admins, db, now, totp,
		);
		assert.equal(replay.status, 401);

		// Unlocked admin gets overview + dashboard; another account cannot reuse cookie
		const unlockedApi = await handleAdminApi(
			new Request("https://example.test/api/admin/overview", { headers: { cookie: `${adminCookie}; ${twoFaCookie}` } }),
			authEnv, admins, db, now, totp,
		);
		assert.equal(unlockedApi.status, 200);
		assert.equal((await unlockedApi.json() as { twoFactor: { enabled: boolean; verified: boolean } }).twoFactor.verified, true);
		const dashHtml = await (await handleAdminPage(
			new Request("https://example.test/admin", { headers: { cookie: `${adminCookie}; ${twoFaCookie}` } }),
			authEnv, admins, now, totp,
		)).text();
		assert.match(dashHtml, /2FA active/);
		assert.ok(!dashHtml.includes("innerHTML"));

		const hijack = await handleAdminApi(
			new Request("https://example.test/api/admin/overview", { headers: { cookie: `${bobCookie}; ${twoFaCookie}` } }),
			authEnv, admins, db, now, totp,
		);
		assert.equal(hijack.status, 403);

		// Lock endpoint clears cookie
		const lockRes = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/lock", {
				method: "POST",
				headers: { cookie: `${adminCookie}; ${twoFaCookie}`, origin: "https://example.test" },
			}),
			authEnv, admins, db, now, totp,
		);
		assert.equal(lockRes.status, 200);
		assert.match(lockRes.headers.getSetCookie().join(";"), /kw_admin_2fa=;.*Max-Age=0/);

		// Clear logs is blocked when 2FA is disabled too (never exposed without 2FA)
		const clear2faOff = await handleAdminApi(
			new Request("https://example.test/api/admin/events/clear", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ confirm: "CLEAR" }),
			}),
			authEnv, admins, db, now, { configured: false, key: null },
		);
		assert.equal(clear2faOff.status, 403);

		// Confirm clear-logs requires same-origin, confirm="CLEAR", and 2FA when enabled, and preserves users
		const noConfirm = await handleAdminApi(
			new Request("https://example.test/api/admin/events/clear", {
				method: "POST",
				headers: { cookie: `${adminCookie}; ${twoFaCookie}`, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({}),
			}),
			authEnv, admins, db, now, totp,
		);
		assert.equal(noConfirm.status, 400);

		const clearNo2fa = await handleAdminApi(
			new Request("https://example.test/api/admin/events/clear", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ confirm: "CLEAR" }),
			}),
			authEnv, admins, db, now, totp,
		);
		assert.equal(clearNo2fa.status, 403);

		await recordAccessEvent(db, {
			sub: userSession.sub, email: userSession.email, name: userSession.name,
			event: "sign_in", at: now, country: "IN", ipHash: "1111222233334444", userAgent: "Chrome/159",
		});
		const cleared = await handleAdminApi(
			new Request("https://example.test/api/admin/events/clear", {
				method: "POST",
				headers: { cookie: `${adminCookie}; ${twoFaCookie}`, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ confirm: "CLEAR" }),
			}),
			authEnv, admins, db, now, totp,
		);
		assert.equal(cleared.status, 200);
		assert.equal((await cleared.json() as { deleted: number }).deleted, 1);
		assert.equal((raw.prepare("SELECT COUNT(*) AS n FROM access_events").get() as { n: number }).n, 0);
		assert.equal((raw.prepare("SELECT COUNT(*) AS n FROM users").get() as { n: number }).n, 1);

		// 4 more bad codes (1 replay already counted = 5 total) trigger 429 lockout
		const futureStepCode = await totpAtStep(totp.key!, Math.floor((now + 60_000) / 1000 / 30));
		const wrongCode = String((Number(futureStepCode) + 1) % 1_000_000).padStart(6, "0");
		for (let i = 0; i < 4; i++) {
			const res = await handleAdminApi(
				new Request("https://example.test/api/admin/2fa/verify", {
					method: "POST",
					headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
					body: JSON.stringify({ code: wrongCode }),
				}),
				authEnv, admins, db, now + 60_000, totp,
			);
			assert.equal(res.status, i < 3 ? 401 : 429);
		}
	} finally {
		raw.close();
	}
});

test("QR encoder produces valid ISO/IEC 18004 structure and RS syndromes", () => {
	// Verify RS generator against known ISO/IEC 18004 V1-L "HELLO WORLD" (or simple check: zero syndromes).
	const msg = new Uint8Array([0x40, 0x54, 0x86, 0x56, 0xc6, 0xc6, 0xf2, 0x05, 0x76, 0xf7, 0x26, 0xc6, 0x40, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11]);
	const ec = rsComputeEc(msg, 7);
	assert.equal(ec.length, 7);
	// GF(256) syndrome check at roots alpha^0..alpha^6 must all equal 0.
	const full = new Uint8Array(msg.length + ec.length);
	full.set(msg, 0);
	full.set(ec, msg.length);
	const gfMul = (a: number, b: number) => {
		let p = 0;
		for (let i = 0; i < 8; i++) {
			if (b & 1) p ^= a;
			const hi = a & 0x80;
			a = (a << 1) & 0xff;
			if (hi) a ^= 0x1d;
			b >>= 1;
		}
		return p;
	};
	let alpha = 1;
	for (let r = 0; r < 7; r++) {
		let val = 0;
		for (let i = 0; i < full.length; i++) val = gfMul(val, alpha) ^ full[i]!;
		assert.equal(val, 0, `RS syndrome non-zero at root ${r}`);
		alpha = gfMul(alpha, 2);
	}
	// ISO/IEC 18004 format info for ECC-L mask 0 = 111011111000100 (0x77c4).
	assert.equal(formatInfoBits(0), 0x77c4);

	// Encode a realistic otpauth URI (fits cleanly in V5/V6-L).
	const uri = buildOtpAuthUri("abdulhamidshaikh008@gmail.com", TOTP_BASE32);
	const qr = encodeQr(uri);
	assert.ok(qr.version >= 5 && qr.version <= 6);
	assert.equal(qr.viewSize, qr.size + 8);
	assert.ok(qr.path.startsWith("M") && qr.path.endsWith("z"));
	// Top-left finder corners (0,0), (0,6), (6,0), (6,6), center (3,3) dark; (1,1) light; dark module (size-8,8) dark.
	const at = (r: number, c: number) => qr.modules[r * qr.size + c];
	assert.equal(at(0, 0), 1);
	assert.equal(at(3, 3), 1);
	assert.equal(at(1, 1), 0);
	assert.equal(at(0, qr.size - 1), 1);
	assert.equal(at(qr.size - 1, 0), 1);
	assert.equal(at(qr.size - 8, 8), 1);
	// Very long email still truncates cleanly to fit V6-L (<=134 B).
	const longUri = buildOtpAuthUri("a".repeat(120) + "@example.com", TOTP_BASE32);
	assert.ok(encodeQr(longUri).version <= 6);
});

test("self-serve D1 2FA enrollment encrypts secrets, gates /admin, and respects env precedence", async () => {
	const { db, raw } = makeSqliteD1();
	try {
		const admins = readAdminEmails({ ADMIN_EMAILS: "owner@example.test" });
		const adminCookie = await authCookieFor(adminSession);
		const now = 1_766_810_000_000;

		// Env secret cannot be overridden or disabled via UI (409)
		const envTotp = readAdminTotpConfig({ ADMIN_TOTP_SECRET: TOTP_BASE32 });
		assert.equal((await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/setup", { method: "POST", headers: { cookie: adminCookie, origin: "https://example.test" } }),
			authEnv, admins, db, now, envTotp,
		)).status, 409);

		// Setup starts pending encrypted secret without enabling 2FA yet
		const setupRes = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/setup", { method: "POST", headers: { cookie: adminCookie, origin: "https://example.test" } }),
			authEnv, admins, db, now,
		);
		assert.equal(setupRes.status, 200);
		const setup = await setupRes.json() as { secret: string; qr: { viewSize: number; path: string }; rotating: boolean };
		assert.match(setup.secret, /^[A-Z2-7]{32}$/);
		assert.equal(setup.rotating, false);
		assert.ok(setup.qr.viewSize > 29 && setup.qr.path.startsWith("M"));

		const rowBefore = raw.prepare("SELECT totp_enabled, totp_sealed, totp_pending_sealed FROM admin_2fa_guard WHERE sub = ?").get(adminSession.sub) as Record<string, unknown>;
		assert.equal(rowBefore.totp_enabled, 0);
		assert.equal(rowBefore.totp_sealed, null);
		assert.ok(typeof rowBefore.totp_pending_sealed === "string" && !String(rowBefore.totp_pending_sealed).includes(setup.secret));

		// Wrong code does not enable 2FA
		const key = decodeBase32(setup.secret)!;
		const validCode = await totpAtStep(key, Math.floor(now / 1000 / 30));
		const wrongCode = String((Number(validCode) + 1) % 1_000_000).padStart(6, "0");
		const badEnable = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/enable", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ code: wrongCode }),
			}),
			authEnv, admins, db, now,
		);
		assert.equal(badEnable.status, 401);

		// Valid code enables 2FA, encrypts secret in D1, and returns unlocked cookie
		const enableRes = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/enable", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ code: validCode }),
			}),
			authEnv, admins, db, now,
		);
		assert.equal(enableRes.status, 200);
		const enableBody = await enableRes.json() as { recoveryCodes: string[] };
		assert.equal(enableBody.recoveryCodes.length, 8);
		for (const c of enableBody.recoveryCodes) assert.match(c, /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/);
		const twoFaCookie = enableRes.headers.getSetCookie().find((c) => c.startsWith("kw_admin_2fa="))!.split(";")[0]!;
		const rowAfter = raw.prepare("SELECT totp_enabled, totp_sealed, totp_pending_sealed, totp_recovery_hashes FROM admin_2fa_guard WHERE sub = ?").get(adminSession.sub) as Record<string, unknown>;
		assert.equal(rowAfter.totp_enabled, 1);
		assert.equal(rowAfter.totp_pending_sealed, null);
		assert.ok(typeof rowAfter.totp_sealed === "string" && !String(rowAfter.totp_sealed).includes(setup.secret));
		assert.ok(!String(rowAfter.totp_recovery_hashes).includes(enableBody.recoveryCodes[0]!.replace("-", "")));

		// Without 2FA cookie, /admin shows the 6-digit gate + recovery key option and rotating is blocked
		const gateHtml = await (await handleAdminPage(
			new Request("https://example.test/admin", { headers: { cookie: adminCookie } }),
			authEnv, admins, now, { configured: false, key: null }, db,
		)).text();
		assert.match(gateHtml, /totp-code/);
		assert.match(gateHtml, /recovery key/i);
		assert.equal((await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/setup", { method: "POST", headers: { cookie: adminCookie, origin: "https://example.test" } }),
			authEnv, admins, db, now,
		)).status, 403);

		// One-time recovery key unlocks /admin once, decrements remaining to 7, and cannot be reused
		const recUse = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/verify", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ recoveryCode: enableBody.recoveryCodes[0]!.toLowerCase() }),
			}),
			authEnv, admins, db, now,
		);
		assert.equal(recUse.status, 200);
		assert.equal((await recUse.json() as { usedRecovery: boolean; remaining: number }).remaining, 7);
		const recReplay = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/verify", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ recoveryCode: enableBody.recoveryCodes[0] }),
			}),
			authEnv, admins, db, now,
		);
		assert.equal(recReplay.status, 401);

		// Overview reports remaining recovery keys
		const ovAfter = await (await handleAdminApi(
			new Request("https://example.test/api/admin/overview", { headers: { cookie: `${adminCookie}; ${twoFaCookie}` } }),
			authEnv, admins, db, now,
		)).json() as { twoFactor: { recoveryRemaining: number } };
		assert.equal(ovAfter.twoFactor.recoveryRemaining, 7);

		// Regenerate recovery keys replaces old unused keys with 8 new ones (needs fresh TOTP step)
		const regenTime = now + 30_000;
		const regenCode = await totpAtStep(key, Math.floor(regenTime / 1000 / 30));
		const regenRes = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/recovery/regenerate", {
				method: "POST",
				headers: { cookie: `${adminCookie}; ${twoFaCookie}`, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ code: regenCode }),
			}),
			authEnv, admins, db, regenTime,
		);
		assert.equal(regenRes.status, 200);
		const regenBody = await regenRes.json() as { recoveryCodes: string[] };
		assert.equal(regenBody.recoveryCodes.length, 8);
		// Old unused key [1] is now invalid
		assert.equal((await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/verify", {
				method: "POST",
				headers: { cookie: adminCookie, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ recoveryCode: enableBody.recoveryCodes[1] }),
			}),
			authEnv, admins, db, regenTime,
		)).status, 401);

		// With 2FA cookie, dashboard shows 2FA active & Security button (no innerHTML)
		const dash = await (await handleAdminPage(
			new Request("https://example.test/admin", { headers: { cookie: `${adminCookie}; ${twoFaCookie}` } }),
			authEnv, admins, regenTime, { configured: false, key: null }, db,
		)).text();
		assert.match(dash, /2FA active/);
		assert.match(dash, /btn-security/);
		assert.match(dash, /btn-clear-logs/);
		assert.ok(!dash.includes("innerHTML"));

		// Disable requires a fresh next-step code (same step replay rejected!)
		assert.equal((await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/disable", {
				method: "POST",
				headers: { cookie: `${adminCookie}; ${twoFaCookie}`, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ code: regenCode }),
			}),
			authEnv, admins, db, regenTime,
		)).status, 401);

		const nextTime = regenTime + 30_000;
		const nextCode = await totpAtStep(key, Math.floor(nextTime / 1000 / 30));
		const disRes = await handleAdminApi(
			new Request("https://example.test/api/admin/2fa/disable", {
				method: "POST",
				headers: { cookie: `${adminCookie}; ${twoFaCookie}`, origin: "https://example.test", "content-type": "application/json" },
				body: JSON.stringify({ code: nextCode }),
			}),
			authEnv, admins, db, nextTime,
		);
		assert.equal(disRes.status, 200);
		const rowDis = raw.prepare("SELECT totp_enabled, totp_sealed, totp_recovery_hashes FROM admin_2fa_guard WHERE sub = ?").get(adminSession.sub) as Record<string, unknown>;
		assert.equal(rowDis.totp_enabled, 0);
		assert.equal(rowDis.totp_sealed, null);
		assert.equal(rowDis.totp_recovery_hashes, null);
	} finally {
		raw.close();
	}
});
