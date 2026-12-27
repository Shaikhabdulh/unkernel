// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Zero-dependency RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s step) using Web
// Crypto API so it runs identically on Cloudflare Workers and Node 24.

const BASE32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 chars, no 0/O/1/I
export const RECOVERY_CODE_COUNT = 8;
const TOTP_STEP_S = 30;
const TOTP_DIGITS = 6;
const MIN_SECRET_BYTES = 10;
const enc = new TextEncoder();

export interface AdminTotpConfig {
	/** True when ADMIN_TOTP_SECRET env var is present (even if malformed, fail closed). */
	configured: boolean;
	/** Decoded raw key bytes when valid; null when unset or invalid. */
	key: Uint8Array | null;
	/** Where the active secret originates. */
	source?: "env" | "db" | "none";
	/** Remaining single-use D1 recovery keys (when source === "db"). */
	recoveryRemaining?: number;
}

/** Encode raw bytes into RFC 4648 Base32 (no padding). */
export function encodeBase32(bytes: Uint8Array): string {
	let bits = 0;
	let value = 0;
	let out = "";
	for (let i = 0; i < bytes.length; i++) {
		value = (value << 8) | bytes[i]!;
		bits += 8;
		while (bits >= 5) {
			out += BASE32_ALPHA[(value >>> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	if (bits > 0) out += BASE32_ALPHA[(value << (5 - bits)) & 31];
	return out;
}

/** Generate a fresh 160-bit random Base32 TOTP secret. */
export function generateTotpSecret(): string {
	const bytes = new Uint8Array(20);
	crypto.getRandomValues(bytes);
	return encodeBase32(bytes);
}

/** Build a compact otpauth:// URI guaranteed to fit QR Versions 1..6-L (<=134 B). */
export function buildOtpAuthUri(email: string, secretBase32: string): string {
	const cleanLabel = encodeURIComponent(email.trim()).slice(0, 48);
	return `otpauth://totp/unkernel:${cleanLabel}?secret=${secretBase32}&issuer=unkernel`;
}

/** Decode an RFC 4648 Base32 secret (case-insensitive, ignores spaces, hyphens, '='). */
export function decodeBase32(raw: string): Uint8Array | null {
	const cleaned = raw.toUpperCase().replace(/[\s=-]+/g, "");
	if (!cleaned) return null;
	let bits = 0;
	let value = 0;
	const out: number[] = [];
	for (let i = 0; i < cleaned.length; i++) {
		const idx = BASE32_ALPHA.indexOf(cleaned[i]!);
		if (idx < 0) return null;
		value = (value << 5) | idx;
		bits += 5;
		if (bits >= 8) {
			out.push((value >>> (bits - 8)) & 0xff);
			bits -= 8;
		}
	}
	return new Uint8Array(out);
}

/** Read ADMIN_TOTP_SECRET. Empty/unset disables env-level 2FA; malformed fails closed. */
export function readAdminTotpConfig(env: Record<string, unknown> = {}): AdminTotpConfig {
	const raw = typeof env.ADMIN_TOTP_SECRET === "string" ? env.ADMIN_TOTP_SECRET.trim() : "";
	if (!raw) return { configured: false, key: null, source: "none" };
	const key = decodeBase32(raw);
	if (!key || key.byteLength < MIN_SECRET_BYTES) return { configured: true, key: null, source: "env" };
	return { configured: true, key, source: "env" };
}

/** Compute the 6-digit HOTP/TOTP value for a given integer time step. */
export async function totpAtStep(secret: Uint8Array, step: number): Promise<string> {
	const counter = new Uint8Array(8);
	let n = BigInt(step);
	for (let i = 7; i >= 0; i--) {
		counter[i] = Number(n & 0xffn);
		n >>= 8n;
	}
	const key = await crypto.subtle.importKey(
		"raw",
		secret as Uint8Array<ArrayBuffer>,
		{ name: "HMAC", hash: "SHA-1" },
		false,
		["sign"],
	);
	const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
	const offset = mac[mac.length - 1]! & 0x0f;
	const bin =
		((mac[offset]! & 0x7f) << 24)
		| (mac[offset + 1]! << 16)
		| (mac[offset + 2]! << 8)
		| mac[offset + 3]!;
	return String(bin % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, "0");
}

function timingSafeEqualStr(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	return diff === 0;
}

/** Verify a 6-digit TOTP code with ±1 step drift and replay rejection. */
export async function verifyTotpCode(
	secret: Uint8Array,
	rawCode: string,
	nowMs: number = Date.now(),
	lastAcceptedStep: number = -1,
): Promise<{ ok: true; step: number } | { ok: false }> {
	const code = rawCode.replace(/\s+/g, "");
	if (!/^\d{6}$/.test(code)) return { ok: false };
	const currentStep = Math.floor(nowMs / 1000 / TOTP_STEP_S);
	let matchedStep = -1;
	for (const delta of [-1, 0, 1]) {
		const step = currentStep + delta;
		if (step < 0) continue;
		const expected = await totpAtStep(secret, step);
		if (timingSafeEqualStr(code, expected) && step > matchedStep) matchedStep = step;
	}
	if (matchedStep < 0 || matchedStep <= lastAcceptedStep) return { ok: false };
	return { ok: true, step: matchedStep };
}

/** Generate N single-use recovery keys formatted as XXXX-XXXX (40 bits each). */
export function generateRecoveryCodes(count: number = RECOVERY_CODE_COUNT): string[] {
	const out: string[] = [];
	const seen = new Set<string>();
	while (out.length < count) {
		const b = new Uint8Array(8);
		crypto.getRandomValues(b);
		let raw = "";
		for (let i = 0; i < 8; i++) raw += RECOVERY_ALPHA[b[i]! & 31];
		if (seen.has(raw)) continue;
		seen.add(raw);
		out.push(`${raw.slice(0, 4)}-${raw.slice(4)}`);
	}
	return out;
}

/** Normalize user-entered recovery code (uppercase, strips spaces/hyphens). */
export function normalizeRecoveryCode(raw: string): string | null {
	const clean = raw.toUpperCase().replace(/[\s-]+/g, "");
	return /^[A-HJ-NP-Z2-9]{8}$/.test(clean) ? clean : null;
}

/** HMAC-SHA256 hash of a normalized recovery code bound to admin sub + Worker secret. */
export async function hashRecoveryCode(normalizedCode: string, sub: string, secret: Uint8Array): Promise<string> {
	const key = await crypto.subtle.importKey(
		"raw",
		secret as Uint8Array<ArrayBuffer>,
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(`recovery:${sub}:${normalizedCode}`)));
	let hex = "";
	for (let i = 0; i < sig.length; i++) hex += sig[i]!.toString(16).padStart(2, "0");
	return hex;
}

/** Verify and remove one matching hash using constant-time comparison. */
export async function consumeRecoveryHash(
	hashes: string[],
	rawCode: string,
	sub: string,
	secret: Uint8Array,
): Promise<{ ok: true; remainingHashes: string[] } | { ok: false }> {
	const norm = normalizeRecoveryCode(rawCode);
	if (!norm || hashes.length === 0) return { ok: false };
	const candidate = await hashRecoveryCode(norm, sub, secret);
	let matchIdx = -1;
	for (let i = 0; i < hashes.length; i++) {
		if (timingSafeEqualStr(candidate, hashes[i]!) && matchIdx < 0) matchIdx = i;
	}
	if (matchIdx < 0) return { ok: false };
	const remainingHashes = hashes.filter((_, i) => i !== matchIdx);
	return { ok: true, remainingHashes };
}
