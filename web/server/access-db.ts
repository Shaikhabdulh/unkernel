// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Cloudflare D1 access-audit writer (best-effort auth telemetry) and strictly
// SELECT-only query helpers for the read-only /admin dashboard. Uses only Web
// standard APIs so it runs identically on Cloudflare Workers and Node's sqlite.
import type { AuthSession } from "./auth-crypto.ts";

export interface D1MetaLike {
	changes?: number;
}

export interface D1ResultLike<T = Record<string, unknown>> {
	results: T[];
	meta?: D1MetaLike;
}

export interface D1RunResultLike {
	success: boolean;
	meta?: D1MetaLike;
}

export interface D1PreparedStatementLike {
	bind(...values: unknown[]): D1PreparedStatementLike;
	first<T = Record<string, unknown>>(): Promise<T | null>;
	all<T = Record<string, unknown>>(): Promise<D1ResultLike<T>>;
	run(): Promise<D1RunResultLike>;
}

/** Minimal structural subset of Cloudflare's D1Database binding. */
export interface D1DatabaseLike {
	prepare(query: string): D1PreparedStatementLike;
	batch?(statements: D1PreparedStatementLike[]): Promise<D1RunResultLike[]>;
}

export type AccessEventType = "sign_in" | "token_refresh" | "sign_out";
export type UserSortKey = "last_seen" | "first_seen" | "sign_ins" | "email";

export interface RecordAccessEventInput {
	sub: string;
	email: string;
	name: string;
	picture?: string | null;
	event: AccessEventType;
	at?: number;
	country?: string | null;
	ipHash?: string | null;
	userAgent?: string | null;
}

export interface AdminHourlyBucket {
	hourMs: number;
	signIns: number;
	refreshes: number;
	signOuts: number;
}

export interface AdminCountryRow {
	country: string;
	count: number;
}

export interface AdminLiveCounts {
	total: number;
	signedIn: number;
	guests: number;
	tabs: number;
	windowMs: number;
}

export interface AdminOverview {
	dbBound: boolean;
	now: number;
	totals: {
		users: number;
		active24h: number;
		active7d: number;
		active30d: number;
		signIns24h: number;
		refreshes24h: number;
		signOuts24h: number;
	};
	live: AdminLiveCounts;
	hourly: AdminHourlyBucket[];
	countries: AdminCountryRow[];
}

export interface AdminUserRow {
	sub: string;
	email: string;
	name: string;
	firstSeenAt: number;
	lastSeenAt: number;
	signInCount: number;
	refreshCount: number;
	lastEvent: string;
	lastCountry: string | null;
	lastIpHash: string | null;
	lastUserAgent: string | null;
	online: boolean;
}

export interface AdminEventRow {
	id: number;
	userSub: string;
	email: string | null;
	name: string | null;
	event: string;
	at: number;
	country: string | null;
	ipHash: string | null;
	userAgent: string | null;
}

const VALID_EVENTS = new Set<AccessEventType>(["sign_in", "token_refresh", "sign_out"]);
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
export const LIVE_WINDOW_MS = 5 * 60_000;
export const ADMIN_2FA_MAX_FAILS = 5;
export const ADMIN_2FA_LOCK_MS = 15 * 60_000;
const enc = new TextEncoder();

/** Parse comma-separated ADMIN_EMAILS (lowercased, trimmed). Empty set fails closed. */
export function readAdminEmails(env: Record<string, unknown> = {}): Set<string> {
	const raw = typeof env.ADMIN_EMAILS === "string" ? env.ADMIN_EMAILS : "";
	const out = new Set<string>();
	for (const part of raw.split(",")) {
		const email = part.trim().toLowerCase();
		if (email) out.add(email);
	}
	return out;
}

/** True only when the session has a verified Google email listed in ADMIN_EMAILS. */
export function isAdminSession(session: AuthSession | null | undefined, adminEmails: Set<string>): boolean {
	if (!session || adminEmails.size === 0 || session.emailVerified !== true) return false;
	const email = session.email.trim().toLowerCase();
	return Boolean(email) && adminEmails.has(email);
}

/** Return first 16 hex chars of HMAC-SHA256(client IP), or null if no IP header is present. */
export async function hashClientIp(req: Request, secret: Uint8Array): Promise<string | null> {
	const rawIp =
		req.headers.get("cf-connecting-ip")?.trim()
		|| req.headers.get("x-forwarded-for")?.split(",")[0]?.trim()
		|| "";
	if (!rawIp || secret.byteLength !== 32) return null;
	const key = await crypto.subtle.importKey(
		"raw",
		secret as Uint8Array<ArrayBuffer>,
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(rawIp)));
	let hex = "";
	for (let i = 0; i < 8; i++) hex += sig[i]!.toString(16).padStart(2, "0");
	return hex;
}

/** Extract privacy-safe request metadata (country, HMAC-hashed IP, truncated UA). */
export async function extractRequestMeta(
	req: Request,
	secret: Uint8Array,
): Promise<{ country: string | null; ipHash: string | null; userAgent: string | null }> {
	const rawCountry = req.headers.get("cf-ipcountry")?.trim().toUpperCase() ?? "";
	const country = /^[A-Z0-9]{2,8}$/.test(rawCountry) ? rawCountry : null;
	const rawUa = req.headers.get("user-agent")?.trim() ?? "";
	const userAgent = rawUa ? rawUa.slice(0, 160) : null;
	const ipHash = await hashClientIp(req, secret).catch(() => null);
	return { country, ipHash, userAgent };
}

/** Upsert user summary and append one audit event (used only by auth routes). */
export async function recordAccessEvent(db: D1DatabaseLike, input: RecordAccessEventInput): Promise<void> {
	if (!VALID_EVENTS.has(input.event)) throw new Error(`invalid access event: ${input.event}`);
	const at = input.at ?? Date.now();
	const signInInc = input.event === "sign_in" ? 1 : 0;
	const refreshInc = input.event === "token_refresh" ? 1 : 0;
	const picture = input.picture ?? null;
	const country = input.country ?? null;
	const ipHash = input.ipHash ?? null;
	const userAgent = input.userAgent ?? null;

	const upsertUser = db.prepare(
		`INSERT INTO users (
			sub, email, name, picture, first_seen_at, last_seen_at,
			sign_in_count, refresh_count, last_event, last_country, last_ip_hash, last_user_agent
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(sub) DO UPDATE SET
			email = excluded.email,
			name = excluded.name,
			picture = COALESCE(excluded.picture, users.picture),
			last_seen_at = MAX(users.last_seen_at, excluded.last_seen_at),
			sign_in_count = users.sign_in_count + excluded.sign_in_count,
			refresh_count = users.refresh_count + excluded.refresh_count,
			last_event = CASE WHEN excluded.last_seen_at >= users.last_seen_at THEN excluded.last_event ELSE users.last_event END,
			last_country = COALESCE(excluded.last_country, users.last_country),
			last_ip_hash = COALESCE(excluded.last_ip_hash, users.last_ip_hash),
			last_user_agent = COALESCE(excluded.last_user_agent, users.last_user_agent)`,
	).bind(
		input.sub, input.email, input.name, picture, at, at,
		signInInc, refreshInc, input.event, country, ipHash, userAgent,
	);

	const insertEvent = db.prepare(
		`INSERT INTO access_events (user_sub, event, at, country, ip_hash, user_agent)
		VALUES (?, ?, ?, ?, ?, ?)`,
	).bind(input.sub, input.event, at, country, ipHash, userAgent);

	if (typeof db.batch === "function") {
		await db.batch([upsertUser, insertEvent]);
	} else {
		await upsertUser.run();
		await insertEvent.run();
	}
}

/** Delete all rows from access_events (keeps user summaries intact). */
export async function clearAccessEvents(db: D1DatabaseLike): Promise<number> {
	const res = await db.prepare(`DELETE FROM access_events`).run();
	return Number(res.meta?.changes ?? 0);
}

/** Upsert a tab presence heartbeat and optionally prune stale rows (>1 h). */
export async function recordPresenceHeartbeat(
	db: D1DatabaseLike,
	input: { sessionId: string; userSub: string | null; country: string | null; at?: number; prune?: boolean },
): Promise<void> {
	const at = input.at ?? Date.now();
	const upsert = db.prepare(
		`INSERT INTO presence (session_id, user_sub, country, last_seen_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(session_id) DO UPDATE SET
			user_sub = excluded.user_sub,
			country = COALESCE(excluded.country, presence.country),
			last_seen_at = MAX(presence.last_seen_at, excluded.last_seen_at)`,
	).bind(input.sessionId, input.userSub, input.country, at);
	if (input.prune) {
		const pruneStmt = db.prepare(`DELETE FROM presence WHERE last_seen_at < ?`).bind(at - HOUR_MS);
		if (typeof db.batch === "function") await db.batch([upsert, pruneStmt]);
		else { await upsert.run(); await pruneStmt.run(); }
	} else {
		await upsert.run();
	}
}

export async function removePresenceSession(db: D1DatabaseLike, sessionId: string): Promise<void> {
	await db.prepare(`DELETE FROM presence WHERE session_id = ?`).bind(sessionId).run();
}

export async function removePresenceForUser(db: D1DatabaseLike, userSub: string): Promise<void> {
	await db.prepare(`DELETE FROM presence WHERE user_sub = ?`).bind(userSub).run();
}

export interface Admin2faGuardState {
	fails: number;
	lockedUntil: number;
	lastStep: number;
	totpEnabled: boolean;
	totpSealed: string | null;
	totpPendingSealed: string | null;
	totpUpdatedAt: number | null;
	totpRecoveryHashes: string[];
}

function parseRecoveryHashes(raw: unknown): string[] {
	if (typeof raw !== "string" || !raw) return [];
	try {
		const parsed: unknown = JSON.parse(raw);
		if (!Array.isArray(parsed)) return [];
		return parsed.filter((x): x is string => typeof x === "string" && /^[0-9a-f]{64}$/.test(x));
	} catch {
		return [];
	}
}

export async function getAdmin2faGuard(db: D1DatabaseLike, sub: string): Promise<Admin2faGuardState> {
	const row = await db.prepare(
		`SELECT fails, locked_until, last_step, totp_enabled, totp_sealed, totp_pending_sealed, totp_updated_at, totp_recovery_hashes
		FROM admin_2fa_guard WHERE sub = ?`,
	).bind(sub).first<Record<string, unknown>>();
	if (!row) {
		return {
			fails: 0, lockedUntil: 0, lastStep: -1,
			totpEnabled: false, totpSealed: null, totpPendingSealed: null, totpUpdatedAt: null, totpRecoveryHashes: [],
		};
	}
	return {
		fails: Number(row.fails ?? 0),
		lockedUntil: Number(row.locked_until ?? 0),
		lastStep: Number(row.last_step ?? -1),
		totpEnabled: Number(row.totp_enabled ?? 0) === 1,
		totpSealed: typeof row.totp_sealed === "string" && row.totp_sealed ? row.totp_sealed : null,
		totpPendingSealed: typeof row.totp_pending_sealed === "string" && row.totp_pending_sealed ? row.totp_pending_sealed : null,
		totpUpdatedAt: row.totp_updated_at === null || row.totp_updated_at === undefined ? null : Number(row.totp_updated_at),
		totpRecoveryHashes: parseRecoveryHashes(row.totp_recovery_hashes),
	};
}

export async function setAdmin2faPending(db: D1DatabaseLike, sub: string, pendingSealed: string): Promise<void> {
	await db.prepare(
		`INSERT INTO admin_2fa_guard (sub, fails, locked_until, last_step, totp_enabled, totp_pending_sealed)
		VALUES (?, 0, 0, -1, 0, ?)
		ON CONFLICT(sub) DO UPDATE SET totp_pending_sealed = excluded.totp_pending_sealed`,
	).bind(sub, pendingSealed).run();
}

export async function enableAdmin2fa(
	db: D1DatabaseLike,
	sub: string,
	sealed: string,
	step: number,
	recoveryHashes: string[],
	now: number = Date.now(),
): Promise<void> {
	await db.prepare(
		`INSERT INTO admin_2fa_guard (sub, fails, locked_until, last_step, totp_enabled, totp_sealed, totp_pending_sealed, totp_updated_at, totp_recovery_hashes)
		VALUES (?, 0, 0, ?, 1, ?, NULL, ?, ?)
		ON CONFLICT(sub) DO UPDATE SET
			fails = 0,
			locked_until = 0,
			last_step = MAX(admin_2fa_guard.last_step, excluded.last_step),
			totp_enabled = 1,
			totp_sealed = excluded.totp_sealed,
			totp_pending_sealed = NULL,
			totp_updated_at = excluded.totp_updated_at,
			totp_recovery_hashes = excluded.totp_recovery_hashes`,
	).bind(sub, step, sealed, now, JSON.stringify(recoveryHashes)).run();
}

export async function setAdmin2faRecoveryHashes(
	db: D1DatabaseLike,
	sub: string,
	recoveryHashes: string[],
	resetFails = false,
	step?: number,
): Promise<void> {
	const jsonHashes = JSON.stringify(recoveryHashes);
	if (resetFails && step !== undefined) {
		await db.prepare(
			`UPDATE admin_2fa_guard SET totp_recovery_hashes = ?, fails = 0, locked_until = 0, last_step = MAX(last_step, ?) WHERE sub = ?`,
		).bind(jsonHashes, step, sub).run();
	} else if (resetFails) {
		await db.prepare(
			`UPDATE admin_2fa_guard SET totp_recovery_hashes = ?, fails = 0, locked_until = 0 WHERE sub = ?`,
		).bind(jsonHashes, sub).run();
	} else {
		await db.prepare(
			`UPDATE admin_2fa_guard SET totp_recovery_hashes = ? WHERE sub = ?`,
		).bind(jsonHashes, sub).run();
	}
}

export async function disableAdmin2fa(db: D1DatabaseLike, sub: string, now: number = Date.now()): Promise<void> {
	await db.prepare(
		`UPDATE admin_2fa_guard
		SET totp_enabled = 0, totp_sealed = NULL, totp_pending_sealed = NULL, totp_recovery_hashes = NULL, fails = 0, locked_until = 0, totp_updated_at = ?
		WHERE sub = ?`,
	).bind(now, sub).run();
}

export async function recordAdmin2faFailure(db: D1DatabaseLike, sub: string, now: number = Date.now()): Promise<Admin2faGuardState> {
	const lockAt = now + ADMIN_2FA_LOCK_MS;
	await db.prepare(
		`INSERT INTO admin_2fa_guard (sub, fails, locked_until, last_step)
		VALUES (?, 1, 0, -1)
		ON CONFLICT(sub) DO UPDATE SET
			fails = CASE
				WHEN admin_2fa_guard.locked_until > ? THEN admin_2fa_guard.fails
				WHEN admin_2fa_guard.locked_until > 0 THEN 1
				ELSE admin_2fa_guard.fails + 1
			END,
			locked_until = CASE
				WHEN admin_2fa_guard.locked_until > ? THEN admin_2fa_guard.locked_until
				WHEN admin_2fa_guard.locked_until > 0 THEN 0
				WHEN admin_2fa_guard.fails + 1 >= ? THEN ?
				ELSE 0
			END`,
	).bind(sub, now, now, ADMIN_2FA_MAX_FAILS, lockAt).run();
	return getAdmin2faGuard(db, sub);
}

export async function recordAdmin2faSuccess(db: D1DatabaseLike, sub: string, step: number): Promise<void> {
	await db.prepare(
		`INSERT INTO admin_2fa_guard (sub, fails, locked_until, last_step)
		VALUES (?, 0, 0, ?)
		ON CONFLICT(sub) DO UPDATE SET
			fails = 0,
			locked_until = 0,
			last_step = MAX(admin_2fa_guard.last_step, excluded.last_step)`,
	).bind(sub, step).run();
}

/** Read-only summary counters, live presence, 24h hourly buckets, and top countries (SELECT only). */
export async function queryAdminOverview(db: D1DatabaseLike, now: number = Date.now()): Promise<AdminOverview> {
	const t24h = now - DAY_MS;
	const t7d = now - 7 * DAY_MS;
	const t30d = now - 30 * DAY_MS;
	const tLive = now - LIVE_WINDOW_MS;
	const endHour = Math.floor(now / HOUR_MS);
	const startHour = endHour - 23;

	const userCounts = await db.prepare(
		`SELECT
			COUNT(*) AS users,
			COALESCE(SUM(CASE WHEN last_seen_at >= ? THEN 1 ELSE 0 END), 0) AS active24h,
			COALESCE(SUM(CASE WHEN last_seen_at >= ? THEN 1 ELSE 0 END), 0) AS active7d,
			COALESCE(SUM(CASE WHEN last_seen_at >= ? THEN 1 ELSE 0 END), 0) AS active30d
		FROM users`,
	).bind(t24h, t7d, t30d).first<Record<string, number>>();

	const eventCounts = await db.prepare(
		`SELECT
			COALESCE(SUM(CASE WHEN event = 'sign_in' THEN 1 ELSE 0 END), 0) AS signIns24h,
			COALESCE(SUM(CASE WHEN event = 'token_refresh' THEN 1 ELSE 0 END), 0) AS refreshes24h,
			COALESCE(SUM(CASE WHEN event = 'sign_out' THEN 1 ELSE 0 END), 0) AS signOuts24h
		FROM access_events
		WHERE at >= ?`,
	).bind(t24h).first<Record<string, number>>();

	const liveRow = await db.prepare(
		`SELECT
			COUNT(*) AS tabs,
			COUNT(DISTINCT CASE WHEN user_sub IS NOT NULL THEN user_sub END) AS signedIn,
			COUNT(DISTINCT CASE WHEN user_sub IS NULL THEN session_id END) AS guests
		FROM presence
		WHERE last_seen_at >= ?`,
	).bind(tLive).first<Record<string, number>>();

	const hourlyRows = await db.prepare(
		`SELECT
			CAST(at / 3600000 AS INTEGER) AS h,
			COALESCE(SUM(CASE WHEN event = 'sign_in' THEN 1 ELSE 0 END), 0) AS si,
			COALESCE(SUM(CASE WHEN event = 'token_refresh' THEN 1 ELSE 0 END), 0) AS rf,
			COALESCE(SUM(CASE WHEN event = 'sign_out' THEN 1 ELSE 0 END), 0) AS so
		FROM access_events
		WHERE at >= ?
		GROUP BY h`,
	).bind(startHour * HOUR_MS).all<Record<string, number>>();

	const bucketMap = new Map<number, { si: number; rf: number; so: number }>();
	for (const r of hourlyRows.results) {
		bucketMap.set(Number(r.h), { si: Number(r.si ?? 0), rf: Number(r.rf ?? 0), so: Number(r.so ?? 0) });
	}
	const hourly: AdminHourlyBucket[] = [];
	for (let h = startHour; h <= endHour; h++) {
		const b = bucketMap.get(h);
		hourly.push({ hourMs: h * HOUR_MS, signIns: b?.si ?? 0, refreshes: b?.rf ?? 0, signOuts: b?.so ?? 0 });
	}

	const countryRows = await db.prepare(
		`SELECT COALESCE(NULLIF(last_country, ''), '??') AS country, COUNT(*) AS count
		FROM users
		GROUP BY country
		ORDER BY count DESC, country ASC
		LIMIT 8`,
	).all<Record<string, unknown>>();

	const signedIn = Number(liveRow?.signedIn ?? 0);
	const guests = Number(liveRow?.guests ?? 0);
	return {
		dbBound: true,
		now,
		totals: {
			users: Number(userCounts?.users ?? 0),
			active24h: Number(userCounts?.active24h ?? 0),
			active7d: Number(userCounts?.active7d ?? 0),
			active30d: Number(userCounts?.active30d ?? 0),
			signIns24h: Number(eventCounts?.signIns24h ?? 0),
			refreshes24h: Number(eventCounts?.refreshes24h ?? 0),
			signOuts24h: Number(eventCounts?.signOuts24h ?? 0),
		},
		live: {
			total: signedIn + guests,
			signedIn,
			guests,
			tabs: Number(liveRow?.tabs ?? 0),
			windowMs: LIVE_WINDOW_MS,
		},
		hourly,
		countries: countryRows.results.map((r) => ({ country: String(r.country), count: Number(r.count ?? 0) })),
	};
}

function escapeLike(raw: string): string {
	return raw.replace(/[\\%_]/g, "\\$&");
}

function clampInt(raw: number | undefined, fallback: number, min: number, max: number): number {
	if (typeof raw !== "number" || !Number.isFinite(raw)) return fallback;
	return Math.max(min, Math.min(max, Math.floor(raw)));
}

const USER_ORDER_BY: Record<UserSortKey, string> = {
	last_seen: "last_seen_at DESC, email ASC",
	first_seen: "first_seen_at DESC, email ASC",
	sign_ins: "sign_in_count DESC, last_seen_at DESC",
	email: "email ASC, last_seen_at DESC",
};

/** Validate and normalize a user sort key (falls back to last_seen). */
export function parseUserSort(raw: string | null): UserSortKey {
	if (raw === "first_seen" || raw === "sign_ins" || raw === "email" || raw === "last_seen") return raw;
	return "last_seen";
}

/** Validate an optional event filter string. */
export function isValidAccessEvent(raw: string): raw is AccessEventType {
	return VALID_EVENTS.has(raw as AccessEventType);
}

/** Read-only paginated user list (SELECT only). */
export async function queryAdminUsers(
	db: D1DatabaseLike,
	opts: { q?: string; sort?: UserSortKey; limit?: number; offset?: number; now?: number } = {},
): Promise<{ total: number; limit: number; offset: number; users: AdminUserRow[] }> {
	const limit = clampInt(opts.limit, 50, 1, 100);
	const offset = clampInt(opts.offset, 0, 0, 100_000);
	const sort = opts.sort ?? "last_seen";
	const q = opts.q?.trim() ?? "";
	const tLive = (opts.now ?? Date.now()) - LIVE_WINDOW_MS;

	const where = q ? "WHERE email LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\'" : "";
	const filterParams = q ? [`%${escapeLike(q)}%`, `%${escapeLike(q)}%`] : [];

	const countRow = await db.prepare(`SELECT COUNT(*) AS total FROM users ${where}`)
		.bind(...filterParams)
		.first<{ total: number }>();

	const rows = await db.prepare(
		`SELECT
			sub, email, name, first_seen_at, last_seen_at,
			sign_in_count, refresh_count, last_event,
			last_country, last_ip_hash, last_user_agent,
			EXISTS (SELECT 1 FROM presence p WHERE p.user_sub = users.sub AND p.last_seen_at >= ?) AS online
		FROM users
		${where}
		ORDER BY ${USER_ORDER_BY[sort]}
		LIMIT ? OFFSET ?`,
	).bind(tLive, ...filterParams, limit, offset).all<Record<string, unknown>>();

	return {
		total: Number(countRow?.total ?? 0),
		limit,
		offset,
		users: rows.results.map((r) => ({
			sub: String(r.sub),
			email: String(r.email),
			name: String(r.name),
			firstSeenAt: Number(r.first_seen_at),
			lastSeenAt: Number(r.last_seen_at),
			signInCount: Number(r.sign_in_count),
			refreshCount: Number(r.refresh_count),
			lastEvent: String(r.last_event),
			lastCountry: r.last_country === null || r.last_country === undefined ? null : String(r.last_country),
			lastIpHash: r.last_ip_hash === null || r.last_ip_hash === undefined ? null : String(r.last_ip_hash),
			lastUserAgent: r.last_user_agent === null || r.last_user_agent === undefined ? null : String(r.last_user_agent),
			online: Boolean(r.online),
		})),
	};
}

/** Read-only paginated access event log joined with user email/name (SELECT only). */
export async function queryAdminEvents(
	db: D1DatabaseLike,
	opts: { event?: AccessEventType | null; sub?: string | null; limit?: number; offset?: number } = {},
): Promise<{ total: number; limit: number; offset: number; events: AdminEventRow[] }> {
	const limit = clampInt(opts.limit, 50, 1, 200);
	const offset = clampInt(opts.offset, 0, 0, 100_000);
	const clauses: string[] = [];
	const params: unknown[] = [];

	if (opts.event) {
		clauses.push("e.event = ?");
		params.push(opts.event);
	}
	if (opts.sub) {
		clauses.push("e.user_sub = ?");
		params.push(opts.sub);
	}
	const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";

	const countRow = await db.prepare(`SELECT COUNT(*) AS total FROM access_events e ${where}`)
		.bind(...params)
		.first<{ total: number }>();

	const rows = await db.prepare(
		`SELECT
			e.id, e.user_sub, u.email, u.name, e.event, e.at, e.country, e.ip_hash, e.user_agent
		FROM access_events e
		LEFT JOIN users u ON u.sub = e.user_sub
		${where}
		ORDER BY e.at DESC, e.id DESC
		LIMIT ? OFFSET ?`,
	).bind(...params, limit, offset).all<Record<string, unknown>>();

	return {
		total: Number(countRow?.total ?? 0),
		limit,
		offset,
		events: rows.results.map((r) => ({
			id: Number(r.id),
			userSub: String(r.user_sub),
			email: r.email === null || r.email === undefined ? null : String(r.email),
			name: r.name === null || r.name === undefined ? null : String(r.name),
			event: String(r.event),
			at: Number(r.at),
			country: r.country === null || r.country === undefined ? null : String(r.country),
			ipHash: r.ip_hash === null || r.ip_hash === undefined ? null : String(r.ip_hash),
			userAgent: r.user_agent === null || r.user_agent === undefined ? null : String(r.user_agent),
		})),
	};
}
