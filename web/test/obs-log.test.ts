// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for security-only, zero-PII structured JSON logging.
//   node --test web/test/obs-log.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { emitObsLog, formatObsLog } from "../server/obs-log.ts";

test("formatObsLog emits valid JSON with only allowlisted keys and strips PII/secrets", () => {
	const raw = formatObsLog("warn", "auth.login.denied", {
		route: "/api/auth/google/callback",
		method: "GET",
		status: 400,
		country: "IN",
		reason: "invalid_state",
		// Sensitive fields that MUST be dropped even if accidentally passed:
		email: "victim@example.test",
		sub: "1234567890",
		cookie: "kw_auth=secret",
		authorization: "Bearer ya29.secret",
		refreshToken: "1//secret",
		accessToken: "ya29.secret",
		ip: "203.0.113.10",
		secret: "topsecret",
	} as Record<string, unknown>);
	const parsed = JSON.parse(raw) as Record<string, unknown>;
	assert.equal(parsed.level, "warn");
	assert.equal(parsed.event, "auth.login.denied");
	assert.equal(parsed.route, "/api/auth/google/callback");
	assert.equal(parsed.status, 400);
	assert.equal(parsed.country, "IN");
	assert.equal(parsed.reason, "invalid_state");
	assert.equal(typeof parsed.ts, "string");
	for (const forbidden of ["email", "sub", "cookie", "authorization", "refreshToken", "accessToken", "ip", "secret"]) {
		assert.equal(forbidden in parsed, false, `forbidden key leaked: ${forbidden}`);
	}
	assert.ok(!raw.includes("victim@example.test"));
	assert.ok(!raw.includes("ya29.secret"));
	assert.ok(!raw.includes("203.0.113.10"));
});

test("formatObsLog truncates long strings and sanitizes route query strings", () => {
	const parsed = JSON.parse(formatObsLog("error", "proxy.upstream_error", {
		route: "/release/v1/alpine.erofs?token=secret",
		reason: "x".repeat(300),
		status: 502,
	})) as Record<string, unknown>;
	assert.equal(parsed.route, "/release/v1/alpine.erofs");
	assert.equal(String(parsed.reason).length, 120);
});

test("emitObsLog routes info/warn/error to the matching sink without throwing", () => {
	const seen: Array<{ level: string; line: string }> = [];
	const sink = {
		info: (line: string) => seen.push({ level: "info", line }),
		warn: (line: string) => seen.push({ level: "warn", line }),
		error: (line: string) => seen.push({ level: "error", line }),
	};
	emitObsLog("info", "auth.login.ok", { status: 302 }, sink);
	emitObsLog("warn", "admin.denied", { status: 403 }, sink);
	emitObsLog("error", "admin.error", { status: 500 }, sink);
	assert.deepEqual(seen.map((s) => s.level), ["info", "warn", "error"]);
	for (const s of seen) JSON.parse(s.line);
});
