// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Stateless Web Crypto helpers for Google OAuth 2.0 + PKCE and AES-256-GCM
// encrypted HttpOnly cookies. Uses only Web standard APIs (no node:crypto),
// so it runs identically on Cloudflare Workers, Node, and Vercel.

export interface AuthEnv {
	clientId: string;
	clientSecret: string;
	redirectUri: string;
	cookieSecret: Uint8Array;
}

export interface AuthUser {
	sub: string;
	email: string;
	name: string;
	picture?: string;
}

export interface AuthSession extends AuthUser {
	refreshToken: string;
	emailVerified?: boolean;
	iat: number;
}

export interface OAuthTx {
	state: string;
	verifier: string;
	returnTo: string;
	iat: number;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

function toBase64Url(bytes: Uint8Array): string {
	let bin = "";
	for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
	return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function fromBase64Url(s: string): Uint8Array | null {
	if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
	const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
	try {
		const bin = atob(s.replaceAll("-", "+").replaceAll("_", "/") + pad);
		const out = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
		return out;
	} catch {
		return null;
	}
}

function decodeSecret(raw: string | undefined): Uint8Array | null {
	if (!raw) return null;
	const s = raw.trim();
	if (/^[0-9a-fA-F]{64}$/.test(s)) {
		const out = new Uint8Array(32);
		for (let i = 0; i < 32; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
		return out;
	}
	const bytes = fromBase64Url(s);
	return bytes && bytes.byteLength === 32 ? bytes : null;
}

/** Read and validate the 4 required OAuth env vars; null when unconfigured. */
export function readAuthEnv(env: Record<string, string | undefined> = {}): AuthEnv | null {
	const clientId = env.GOOGLE_CLIENT_ID?.trim();
	const clientSecret = env.GOOGLE_CLIENT_SECRET?.trim();
	const redirectUri = env.GOOGLE_REDIRECT_URI?.trim();
	const cookieSecret = decodeSecret(env.SESSION_COOKIE_SECRET);
	if (!clientId || !clientSecret || !redirectUri || !cookieSecret) return null;
	return { clientId, clientSecret, redirectUri, cookieSecret };
}

function randomBase64Url(byteLen = 32): string {
	const b = new Uint8Array(byteLen);
	crypto.getRandomValues(b);
	return toBase64Url(b);
}

/** Random CSRF state token (32 bytes, base64url). */
export function createState(): string {
	return randomBase64Url(32);
}

/** PKCE S256 verifier + challenge pair. */
export async function createPkcePair(): Promise<{ verifier: string; challenge: string }> {
	const verifier = randomBase64Url(32);
	const digest = await crypto.subtle.digest("SHA-256", enc.encode(verifier));
	return { verifier, challenge: toBase64Url(new Uint8Array(digest)) };
}

async function importAesKey(secret: Uint8Array, usage: KeyUsage): Promise<CryptoKey> {
	return crypto.subtle.importKey("raw", secret as Uint8Array<ArrayBuffer>, "AES-GCM", false, [usage]);
}

/** Encrypt JSON payload into `v1.<iv>.<tag>.<ciphertext>` (base64url). */
export async function sealCookie(payload: object, secret: Uint8Array): Promise<string> {
	if (secret.byteLength !== 32) throw new Error("cookie secret must be 32 bytes");
	const key = await importAesKey(secret, "encrypt");
	const iv = new Uint8Array(12);
	crypto.getRandomValues(iv);
	const pt = enc.encode(JSON.stringify(payload));
	const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pt));
	// Web Crypto appends the 16-byte authentication tag to the ciphertext.
	const ct = sealed.subarray(0, sealed.byteLength - 16);
	const tag = sealed.subarray(sealed.byteLength - 16);
	return `v1.${toBase64Url(iv)}.${toBase64Url(tag)}.${toBase64Url(ct)}`;
}

/** Decrypt and verify a sealed cookie; returns null on any mismatch or corruption. */
export async function unsealCookie<T>(token: string | undefined, secret: Uint8Array): Promise<T | null> {
	if (!token || secret.byteLength !== 32) return null;
	const parts = token.split(".");
	if (parts.length !== 4 || parts[0] !== "v1") return null;
	const iv = fromBase64Url(parts[1]!);
	const tag = fromBase64Url(parts[2]!);
	const ct = fromBase64Url(parts[3]!);
	if (!iv || iv.byteLength !== 12 || !tag || tag.byteLength !== 16 || !ct) return null;
	const combined = new Uint8Array(ct.byteLength + tag.byteLength);
	combined.set(ct, 0);
	combined.set(tag, ct.byteLength);
	try {
		const key = await importAesKey(secret, "decrypt");
		const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: iv as Uint8Array<ArrayBuffer> }, key, combined);
		const parsed: unknown = JSON.parse(dec.decode(pt));
		return parsed && typeof parsed === "object" ? parsed as T : null;
	} catch {
		return null;
	}
}

/** Parse Cookie header into name -> value map (values may contain '='). */
export function parseCookies(header: string | null): Record<string, string> {
	const out: Record<string, string> = {};
	if (!header) return out;
	for (const part of header.split(";")) {
		const eq = part.indexOf("=");
		if (eq <= 0) continue;
		const k = part.slice(0, eq).trim();
		const v = part.slice(eq + 1).trim();
		if (k) out[k] = v;
	}
	return out;
}

/** Format a Set-Cookie header with safe defaults. */
export function formatSetCookie(
	name: string,
	value: string,
	opts: { maxAge: number; secure: boolean; httpOnly?: boolean; sameSite?: "Lax" | "Strict"; path?: string },
): string {
	const attrs = [
		`${name}=${value}`,
		`Path=${opts.path ?? "/"}`,
		`Max-Age=${Math.max(0, Math.floor(opts.maxAge))}`,
		`SameSite=${opts.sameSite ?? "Lax"}`,
	];
	if (opts.httpOnly !== false) attrs.push("HttpOnly");
	if (opts.secure) attrs.push("Secure");
	return attrs.join("; ");
}

/** Accept only relative single-slash return paths (prevents open redirects). */
export function safeReturnTo(raw: string | null | undefined): string {
	if (!raw || !raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) return "/";
	return raw;
}
