-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
-- Read-only access visibility schema for Cloudflare D1.
-- Apply with:
--   npx wrangler d1 migrations apply unkernel-access --remote
--
-- Retention note: access_events holds only small auth audit rows (~150 B each).
-- If you ever want to trim rows older than 90 days manually:
--   DELETE FROM access_events WHERE at < (unixepoch() - 90 * 86400) * 1000;

CREATE TABLE IF NOT EXISTS users (
	sub TEXT PRIMARY KEY,
	email TEXT NOT NULL,
	name TEXT NOT NULL,
	picture TEXT,
	first_seen_at INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL,
	sign_in_count INTEGER NOT NULL DEFAULT 0,
	refresh_count INTEGER NOT NULL DEFAULT 0,
	last_event TEXT NOT NULL DEFAULT 'sign_in',
	last_country TEXT,
	last_ip_hash TEXT,
	last_user_agent TEXT
);

CREATE INDEX IF NOT EXISTS idx_users_last_seen ON users (last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);

CREATE TABLE IF NOT EXISTS access_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_sub TEXT NOT NULL,
	event TEXT NOT NULL CHECK (event IN ('sign_in', 'token_refresh', 'sign_out')),
	at INTEGER NOT NULL,
	country TEXT,
	ip_hash TEXT,
	user_agent TEXT,
	FOREIGN KEY (user_sub) REFERENCES users (sub)
);

CREATE INDEX IF NOT EXISTS idx_events_at ON access_events (at DESC);
CREATE INDEX IF NOT EXISTS idx_events_user_at ON access_events (user_sub, at DESC);
