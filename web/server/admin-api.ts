// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Nitro route wrapper for /api/admin/** (see server/admin-handler.ts).
import { defineHandler } from "nitro";
import { readAdminEmails, type D1DatabaseLike } from "./access-db.ts";
import { handleAdminApi } from "./admin-handler.ts";
import { readAuthEnv } from "./auth-crypto.ts";
import { readAdminTotpConfig } from "./totp.ts";

type WorkerEnv = Record<string, unknown> & { DB?: D1DatabaseLike };

export default defineHandler((event) => {
	const cfEnv =
		(event.req as { runtime?: { cloudflare?: { env?: WorkerEnv } } }).runtime?.cloudflare?.env
		?? (event.context as { cloudflare?: { env?: WorkerEnv } }).cloudflare?.env;
	const envObj: WorkerEnv = cfEnv ?? (process.env as WorkerEnv);
	const authEnv = readAuthEnv(envObj as Record<string, string | undefined>);
	return handleAdminApi(event.req, authEnv, readAdminEmails(envObj), cfEnv?.DB ?? null, Date.now(), readAdminTotpConfig(envObj));
});
