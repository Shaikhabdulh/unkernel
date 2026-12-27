// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Generate a random RFC 6238 TOTP secret (Base32, 160-bit) locally for /admin 2FA.
// Run in your own terminal so the secret never passes through chat or git:
//   node web/scripts/gen-totp.mjs
import { randomBytes } from "node:crypto";

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function encodeBase32(bytes) {
	let bits = 0;
	let value = 0;
	let out = "";
	for (const b of bytes) {
		value = (value << 8) | b;
		bits += 8;
		while (bits >= 5) {
			out += BASE32[(value >>> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
	return out;
}

if (import.meta.main) {
	const secret = encodeBase32(randomBytes(20));
	const label = process.argv[2] || "admin";
	const params = new URLSearchParams({
		secret,
		issuer: "unkernel",
		digits: "6",
		period: "30",
	});
	console.log(`SECRET: ${secret}`);
	console.log(`OTPURI: otpauth://totp/${encodeURIComponent("unkernel Admin")}:${encodeURIComponent(label)}?${params}`);
	console.log("\nAdd SECRET to Google Authenticator / Bitwarden / 1Password (Time-based, 6 digits, 30s).");
	console.log("Then run in web/:  npx --yes wrangler@latest secret put ADMIN_TOTP_SECRET");
}
