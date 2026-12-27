// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Production-only, security-driven structured JSON logger for Cloudflare Workers.
// Strictly allowlists non-PII fields so emails, tokens, cookies, raw IPs, and
// query strings can never enter Workers Logs.

export type ObsLevel = "info" | "warn" | "error";

export interface ObsLogFields {
	route?: string;
	method?: string;
	status?: number;
	country?: string | null;
	durationMs?: number;
	reason?: string;
}

export interface ObsSink {
	info(line: string): void;
	warn(line: string): void;
	error(line: string): void;
}

const ALLOWED_KEYS = new Set(["route", "method", "status", "country", "durationMs", "reason"]);
const MAX_STR = 120;

function sanitizeValue(key: string, value: unknown): string | number | undefined {
	if (typeof value === "number") return Number.isFinite(value) ? value : undefined;
	if (typeof value !== "string") return undefined;
	const trimmed = value.trim();
	if (!trimmed) return undefined;
	// Never retain query strings or fragments in logged routes.
	const clean = key === "route" ? (trimmed.split(/[?#]/)[0] ?? trimmed) : trimmed;
	return clean.length > MAX_STR ? clean.slice(0, MAX_STR) : clean;
}

/** Serialize one allowlisted JSON log line (safe against PII/secret leakage). */
export function formatObsLog(level: ObsLevel, event: string, fields: ObsLogFields = {}): string {
	const out: Record<string, string | number> = {
		ts: new Date().toISOString(),
		level,
		event: event.slice(0, 64),
	};
	for (const [k, v] of Object.entries(fields)) {
		if (!ALLOWED_KEYS.has(k)) continue;
		const clean = sanitizeValue(k, v);
		if (clean !== undefined) out[k] = clean;
	}
	return JSON.stringify(out);
}

/** Emit a structured security/error log line without ever throwing. */
export function emitObsLog(level: ObsLevel, event: string, fields: ObsLogFields = {}, sink: ObsSink = console): void {
	try {
		sink[level](formatObsLog(level, event, fields));
	} catch {
		/* observability must never break request handling */
	}
}

/** Read Cloudflare's non-PII 2-letter country header when present. */
export function reqCountry(req: Request): string | null {
	const raw = req.headers.get("cf-ipcountry")?.trim().toUpperCase() ?? "";
	return /^[A-Z0-9]{2,8}$/.test(raw) ? raw : null;
}
