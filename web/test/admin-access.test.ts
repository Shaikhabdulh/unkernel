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

const SCHEMA_SQL = readFileSync(path.join(import.meta.dirname, "../migrations/0001_access_log.sql"), "utf8");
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
		const ov = await ovRes.json() as { dbBound: boolean; totals: Record<string, number> };
		assert.equal(ov.dbBound, true);
		assert.deepEqual(ov.totals, { users: 3, active24h: 1, active7d: 2, active30d: 2, signIns24h: 1, refreshes24h: 1 });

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
	assert.match(html, /Read-only/i);
	assert.ok(!html.includes("<img src=x onerror=alert(1)>"));
	assert.ok(!html.includes("innerHTML"));
});
