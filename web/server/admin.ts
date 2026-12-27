// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Nitro route wrapper for /admin (see server/admin-page.ts).
import { defineHandler } from "nitro";
import { readAdminEmails } from "./access-db.ts";
import { handleAdminPage } from "./admin-page.ts";
import { readAuthEnv } from "./auth-crypto.ts";
import { readAdminTotpConfig } from "./totp.ts";

export default defineHandler((event) => {
	const cfEnv =
		(event.req as { runtime?: { cloudflare?: { env?: Record<string, unknown> } } }).runtime?.cloudflare?.env
		?? (event.context as { cloudflare?: { env?: Record<string, unknown> } }).cloudflare?.env;
	const envObj = cfEnv ?? (process.env as Record<string, unknown>);
	const authEnv = readAuthEnv(envObj as Record<string, string | undefined>);
	return handleAdminPage(event.req, authEnv, readAdminEmails(envObj), Date.now(), readAdminTotpConfig(envObj));
});
