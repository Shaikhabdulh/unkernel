// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Nitro route wrapper for /api/auth/google/** (see server/auth-google-handler.ts).
import { defineHandler } from "nitro";
import type { D1DatabaseLike } from "./access-db.ts";
import { readAuthEnv } from "./auth-crypto.ts";
import { handleGoogleAuth } from "./auth-google-handler.ts";

type WorkerEnv = Record<string, unknown> & { DB?: D1DatabaseLike };

export default defineHandler((event) => {
	const cfEnv =
		(event.req as { runtime?: { cloudflare?: { env?: WorkerEnv } } }).runtime?.cloudflare?.env
		?? (event.context as { cloudflare?: { env?: WorkerEnv } }).cloudflare?.env;
	const envObj = (cfEnv ?? process.env) as Record<string, string | undefined>;
	return handleGoogleAuth(event.req, readAuthEnv(envObj), fetch, cfEnv?.DB ?? null);
});
