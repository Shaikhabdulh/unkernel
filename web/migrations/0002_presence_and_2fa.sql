-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
-- Live presence heartbeat table and admin TOTP brute-force / replay guard.
-- Apply with:
--   npx wrangler d1 migrations apply unkernel-access --remote

CREATE TABLE IF NOT EXISTS presence (
	session_id TEXT PRIMARY KEY,
	user_sub TEXT,
	country TEXT,
	last_seen_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_presence_seen ON presence (last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_presence_user_seen ON presence (user_sub, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS admin_2fa_guard (
	sub TEXT PRIMARY KEY,
	fails INTEGER NOT NULL DEFAULT 0,
	locked_until INTEGER NOT NULL DEFAULT 0,
	last_step INTEGER NOT NULL DEFAULT -1
);
