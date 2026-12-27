// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for the same-origin /release/<tag>/<file> GitHub release proxy.
//   node --test web/test/release-proxy.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { handleReleaseProxy, isValidReleaseRepo } from "../server/release-proxy.ts";

test("isValidReleaseRepo accepts owner/repo and rejects invalid strings", () => {
	assert.equal(isValidReleaseRepo("Shaikhabdulh/unkernel"), true);
	assert.equal(isValidReleaseRepo("pithings/unkernel"), true);
	assert.equal(isValidReleaseRepo("../evil"), false);
	assert.equal(isValidReleaseRepo("a/b/c"), false);
	assert.equal(isValidReleaseRepo(""), false);
	assert.equal(isValidReleaseRepo("https://github.com/a/b"), false);
});

test("handleReleaseProxy rejects non-GET/HEAD methods and invalid paths or repos", async () => {
	const neverFetch: typeof fetch = async () => { throw new Error("should not fetch"); };
	assert.equal((await handleReleaseProxy(new Request("https://x.test/release/v1/alpine.erofs", { method: "POST" }), "Shaikhabdulh/unkernel", neverFetch)).status, 405);
	assert.equal((await handleReleaseProxy(new Request("https://x.test/release/v1/alpine.erofs"), "bad repo", neverFetch)).status, 500);
	assert.equal((await handleReleaseProxy(new Request("https://x.test/release/../secret/alpine.erofs"), "Shaikhabdulh/unkernel", neverFetch)).status, 400);
	assert.equal((await handleReleaseProxy(new Request("https://x.test/release/v1/a/b.erofs"), "Shaikhabdulh/unkernel", neverFetch)).status, 400);
	assert.equal((await handleReleaseProxy(new Request("https://x.test/release/v1/notes.txt"), "Shaikhabdulh/unkernel", neverFetch)).status, 404);
});

test("handleReleaseProxy forwards Range requests and sets CORP + immutable caching", async () => {
	let seenUrl = "";
	let seenRange: string | null = null;
	const fakeFetch: typeof fetch = async (input, init) => {
		seenUrl = String(input);
		seenRange = new Headers(init?.headers).get("range");
		return new Response(new Uint8Array([1, 2, 3, 4]), {
			status: 206,
			headers: {
				"content-type": "application/octet-stream",
				"content-range": "bytes 0-3/100",
				"content-length": "4",
				"accept-ranges": "bytes",
				etag: '"abc"',
			},
		});
	};
	const res = await handleReleaseProxy(
		new Request("https://unkernel-web.abdulhamid-admin.workers.dev/release/v0.3.0-261227-abc1234/debian.erofs", {
			headers: { range: "bytes=0-3" },
		}),
		"Shaikhabdulh/unkernel",
		fakeFetch,
	);
	assert.equal(seenUrl, "https://github.com/Shaikhabdulh/unkernel/releases/download/v0.3.0-261227-abc1234/debian.erofs");
	assert.equal(seenRange, "bytes=0-3");
	assert.equal(res.status, 206);
	assert.equal(res.headers.get("content-range"), "bytes 0-3/100");
	assert.equal(res.headers.get("cross-origin-resource-policy"), "same-origin");
	assert.equal(res.headers.get("cache-control"), "public, max-age=31536000, immutable");
	assert.deepEqual(new Uint8Array(await res.arrayBuffer()), new Uint8Array([1, 2, 3, 4]));
});

test("handleReleaseProxy handles HEAD, page.json TTL, and upstream errors cleanly", async () => {
	const jsonRes = await handleReleaseProxy(
		new Request("https://x.test/release/v0.3.0-1/page.json"),
		"Shaikhabdulh/unkernel",
		async () => new Response('{"abi":9}', { status: 200, headers: { "content-type": "application/json" } }),
	);
	assert.equal(jsonRes.status, 200);
	assert.equal(jsonRes.headers.get("cache-control"), "public, max-age=300");
	assert.equal(jsonRes.headers.get("cross-origin-resource-policy"), "same-origin");

	const headRes = await handleReleaseProxy(
		new Request("https://x.test/release/v0.3.0-1/alpine.erofs", { method: "HEAD" }),
		"Shaikhabdulh/unkernel",
		async (_url, init) => {
			assert.equal(init?.method, "HEAD");
			return new Response(null, { status: 200, headers: { "content-length": "4046848" } });
		},
	);
	assert.equal(headRes.status, 200);
	assert.equal(headRes.body, null);

	const notFound = await handleReleaseProxy(
		new Request("https://x.test/release/v0.3.0-1/missing.erofs"),
		"Shaikhabdulh/unkernel",
		async () => new Response("Not Found", { status: 404 }),
	);
	assert.equal(notFound.status, 404);
	assert.equal(notFound.headers.get("cache-control"), "no-store");

	const netErr = await handleReleaseProxy(
		new Request("https://x.test/release/v0.3.0-1/alpine.erofs"),
		"Shaikhabdulh/unkernel",
		async () => { throw new Error("network down"); },
	);
	assert.equal(netErr.status, 502);
	assert.equal(netErr.headers.get("cache-control"), "no-store");
});
