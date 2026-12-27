// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Same-origin GitHub release asset proxy (/release/<tag>/<file>) with HTTP
// Range forwarding and CORP: same-origin headers, replacing mirror.unkernel.dev
// on origins it does not allow (e.g. *.workers.dev).
import { emitObsLog, reqCountry } from "./obs-log.ts";

const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const ALLOWED_FILE_RE = /^(?:page\.json|distros\.json|[A-Za-z0-9._-]+\.(?:wasm|wasm\.gz|mjs|erofs|ext4))$/;
const FORWARD_REQ_HEADERS = ["range", "if-range", "if-none-match", "if-modified-since"] as const;
const FORWARD_RES_HEADERS = ["content-type", "content-length", "content-range", "accept-ranges", "etag", "last-modified"] as const;

export function isValidReleaseRepo(repo: string): boolean {
	if (!REPO_RE.test(repo)) return false;
	const parts = repo.split("/");
	return parts.length === 2 && parts[0] !== "." && parts[0] !== ".." && parts[1] !== "." && parts[1] !== "..";
}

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

/** Proxy a single GitHub release asset for `repo` (supports Range / HEAD / COEP). */
export async function handleReleaseProxy(
	req: Request,
	repo: string,
	fetchImpl: typeof fetch = fetch,
): Promise<Response> {
	if (req.method !== "GET" && req.method !== "HEAD") {
		return errorRes(405, "Method not allowed", { allow: "GET, HEAD" });
	}
	if (!isValidReleaseRepo(repo)) {
		return errorRes(500, "Invalid KW_RELEASE_REPO configuration");
	}
	const url = new URL(req.url);
	if (!url.pathname.startsWith("/release/")) {
		return errorRes(400, "Invalid release path");
	}
	const rawParts = url.pathname.slice("/release/".length).split("/");
	if (rawParts.length !== 2) {
		return errorRes(400, "Expected /release/<tag>/<file>");
	}
	let tag: string;
	let file: string;
	try {
		tag = decodeURIComponent(rawParts[0]!);
		file = decodeURIComponent(rawParts[1]!);
	} catch {
		return errorRes(400, "Malformed URL encoding");
	}
	if (!tag || !file || tag === "." || tag === ".." || file === "." || file === ".." || !SEGMENT_RE.test(tag) || !SEGMENT_RE.test(file)) {
		return errorRes(400, "Invalid release tag or file name");
	}
	if (!ALLOWED_FILE_RE.test(file)) {
		return errorRes(404, "Asset type not served");
	}

	const upstreamUrl = `https://github.com/${repo}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(file)}`;
	const reqHeaders = new Headers({ "user-agent": "unkernel-worker-release-proxy" });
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
		emitObsLog("error", "proxy.upstream_error", { route: "/release", method: req.method, status: 502, country: reqCountry(req), reason: "github_fetch_failed" });
		return errorRes(502, "Failed to reach GitHub release asset");
	}
	if (upstream.status >= 500) {
		emitObsLog("error", "proxy.upstream_error", { route: "/release", method: req.method, status: upstream.status, country: reqCountry(req), reason: "github_5xx" });
	}

	const resHeaders = new Headers({
		"cross-origin-resource-policy": "same-origin",
		"x-content-type-options": "nosniff",
	});
	for (const h of FORWARD_RES_HEADERS) {
		const v = upstream.headers.get(h);
		if (v) resHeaders.set(h, v);
	}
	if (upstream.status === 200 || upstream.status === 206 || upstream.status === 304) {
		resHeaders.set(
			"cache-control",
			file.endsWith(".json") ? "public, max-age=300" : "public, max-age=31536000, immutable",
		);
	} else {
		resHeaders.set("cache-control", "no-store");
	}

	return new Response(req.method === "HEAD" ? null : upstream.body, {
		status: upstream.status,
		headers: resHeaders,
	});
}
