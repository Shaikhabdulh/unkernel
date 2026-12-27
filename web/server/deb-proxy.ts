// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Same-origin Debian apt proxy (/deb/debian/** and /deb/debian-security/** ->
// https://deb.debian.org/**) so apt works on origins rejected by mirror.unkernel.dev
// (such as *.workers.dev) without exposing an open proxy.
import { emitObsLog, reqCountry } from "./obs-log.ts";

const ALLOWED_PREFIXES = ["debian/", "debian-security/"] as const;
const FORWARD_REQ_HEADERS = ["range", "if-range", "if-none-match", "if-modified-since"] as const;
const FORWARD_RES_HEADERS = ["content-type", "content-length", "content-range", "accept-ranges", "etag", "last-modified", "cache-control"] as const;

function errorRes(status: number, message: string, extra: Record<string, string> = {}): Response {
	return new Response(JSON.stringify({ error: message }), {
		status,
		headers: {
			"content-type": "application/json; charset=utf-8",
			"cache-control": "no-store",
			"cross-origin-resource-policy": "same-origin",
			...extra,
		},
	});
}

/** Proxy a read-only GET/HEAD request under /deb/(debian|debian-security)/ to deb.debian.org. */
export async function handleDebProxy(
	req: Request,
	fetchImpl: typeof fetch = fetch,
): Promise<Response> {
	if (req.method !== "GET" && req.method !== "HEAD") {
		return errorRes(405, "Method not allowed", { allow: "GET, HEAD" });
	}
	const url = new URL(req.url);
	if (!url.pathname.startsWith("/deb/")) {
		return errorRes(400, "Invalid Debian proxy path");
	}
	const rawRel = url.pathname.slice("/deb/".length);
	if (!rawRel) {
		return errorRes(400, "Missing Debian path");
	}
	if (rawRel.includes("\\") || /[\u0000-\u001f\u007f]/.test(rawRel)) {
		return errorRes(400, "Invalid characters in path");
	}
	for (const seg of rawRel.split("/")) {
		let decoded: string;
		try {
			decoded = decodeURIComponent(seg);
		} catch {
			return errorRes(400, "Malformed URL encoding");
		}
		if (decoded === "." || decoded === ".." || decoded.includes("/") || decoded.includes("\\")) {
			return errorRes(400, "Path traversal rejected");
		}
	}
	if (!ALLOWED_PREFIXES.some((p) => rawRel.startsWith(p))) {
		return errorRes(404, "Repository prefix not allowed");
	}

	const upstreamUrl = `https://deb.debian.org/${rawRel}`;
	const reqHeaders = new Headers({ "user-agent": "unkernel-worker-deb-proxy" });
	for (const h of FORWARD_REQ_HEADERS) {
		const v = req.headers.get(h);
		if (v) reqHeaders.set(h, v);
	}

	let upstream: Response;
	try {
		upstream = await fetchImpl(upstreamUrl, {
			method: req.method,
			headers: reqHeaders,
			redirect: "follow",
		});
	} catch {
		emitObsLog("error", "proxy.upstream_error", { route: "/deb", method: req.method, status: 502, country: reqCountry(req), reason: "debian_fetch_failed" });
		return errorRes(502, "Failed to reach deb.debian.org");
	}
	if (upstream.status >= 500) {
		emitObsLog("error", "proxy.upstream_error", { route: "/deb", method: req.method, status: upstream.status, country: reqCountry(req), reason: "debian_5xx" });
	}

	const resHeaders = new Headers({
		"cross-origin-resource-policy": "same-origin",
		"x-content-type-options": "nosniff",
	});
	for (const h of FORWARD_RES_HEADERS) {
		const v = upstream.headers.get(h);
		if (v) resHeaders.set(h, v);
	}
	if (upstream.status >= 400) {
		resHeaders.set("cache-control", "no-store");
	} else if (!resHeaders.has("cache-control")) {
		resHeaders.set("cache-control", rawRel.endsWith(".deb") ? "public, max-age=86400" : "public, max-age=120");
	}

	return new Response(req.method === "HEAD" ? null : upstream.body, {
		status: upstream.status,
		headers: resHeaders,
	});
}
