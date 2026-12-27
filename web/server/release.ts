// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Nitro route wrapper for /release/<tag>/<file> (see server/release-proxy.ts).
import { defineHandler } from "nitro";
import { handleReleaseProxy } from "./release-proxy.ts";

export default defineHandler((event) => {
	const cfEnv =
		(event.req as { runtime?: { cloudflare?: { env?: Record<string, unknown> } } }).runtime?.cloudflare?.env
		?? (event.context as { cloudflare?: { env?: Record<string, unknown> } }).cloudflare?.env;
	const raw = cfEnv?.KW_RELEASE_REPO ?? process.env.KW_RELEASE_REPO;
	const repo = typeof raw === "string" && raw.trim() ? raw.trim() : "Shaikhabdulh/unkernel";
	return handleReleaseProxy(event.req, repo);
});
