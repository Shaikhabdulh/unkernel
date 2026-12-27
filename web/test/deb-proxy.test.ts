// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for the same-origin /deb/** Debian apt proxy.
//   node --test web/test/deb-proxy.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { handleDebProxy } from "../server/deb-proxy.ts";

test("handleDebProxy rejects non-GET/HEAD methods and path traversal or non-debian prefixes", async () => {
	const never: typeof fetch = async () => { throw new Error("should not fetch"); };
	assert.equal((await handleDebProxy(new Request("https://x.test/deb/debian/dists/trixie/InRelease", { method: "POST" }), never)).status, 405);
	assert.equal((await handleDebProxy(new Request("https://x.test/deb/other/secret"), never)).status, 404);
	assert.equal((await handleDebProxy(new Request("https://x.test/deb/debian/%2e%2e/etc/passwd"), never)).status, 404);
	assert.equal((await handleDebProxy(new Request("https://x.test/deb/debian/..%2fetc/passwd"), never)).status, 400);
	assert.equal((await handleDebProxy(new Request("https://x.test/deb/debian/a%5cb"), never)).status, 400);
	assert.equal((await handleDebProxy(new Request("https://x.test/deb/"), never)).status, 400);
});

test("handleDebProxy proxies debian and debian-security with Range and CORP headers", async () => {
	const seen: Array<{ url: string; range: string | null; method: string }> = [];
	const fakeFetch: typeof fetch = async (input, init) => {
		seen.push({
			url: String(input),
			range: new Headers(init?.headers).get("range"),
			method: init?.method ?? "GET",
		});
		return new Response(new Uint8Array([9, 8, 7]), {
			status: 206,
			headers: {
				"content-type": "application/vnd.debian.binary-package",
				"content-length": "3",
				"content-range": "bytes 0-2/10",
				"cache-control": "public, max-age=120",
			},
		});
	};

	const res1 = await handleDebProxy(
		new Request("https://unkernel-web.abdulhamid-admin.workers.dev/deb/debian/pool/main/n/nano/nano_8.4-1%2bdeb13u1_arm64.deb", {
			headers: { range: "bytes=0-2" },
		}),
		fakeFetch,
	);
	assert.equal(res1.status, 206);
	assert.equal(res1.headers.get("cross-origin-resource-policy"), "same-origin");
	assert.equal(res1.headers.get("content-range"), "bytes 0-2/10");
	assert.equal(seen[0]!.url, "https://deb.debian.org/debian/pool/main/n/nano/nano_8.4-1%2bdeb13u1_arm64.deb");
	assert.equal(seen[0]!.range, "bytes=0-2");

	const res2 = await handleDebProxy(
		new Request("https://unkernel-web.abdulhamid-admin.workers.dev/deb/debian-security/dists/trixie-security/InRelease", { method: "HEAD" }),
		fakeFetch,
	);
	assert.equal(res2.body, null);
	assert.equal(seen[1]!.method, "HEAD");
	assert.equal(seen[1]!.url, "https://deb.debian.org/debian-security/dists/trixie-security/InRelease");
});

test("handleDebProxy handles upstream network failures with 502 no-store", async () => {
	const res = await handleDebProxy(
		new Request("https://x.test/deb/debian/dists/trixie/InRelease"),
		async () => { throw new Error("boom"); },
	);
	assert.equal(res.status, 502);
	assert.equal(res.headers.get("cache-control"), "no-store");
});
