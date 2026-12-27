-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
-- Encrypted self-serve TOTP 2FA enrollment columns on admin_2fa_guard.
-- Secrets are AES-256-GCM sealed with SESSION_COOKIE_SECRET (never plaintext).
-- Apply with:
--   npx wrangler d1 execute unkernel-access --remote --file migrations/0003_admin_2fa_enroll.sql --yes

ALTER TABLE admin_2fa_guard ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admin_2fa_guard ADD COLUMN totp_sealed TEXT;
ALTER TABLE admin_2fa_guard ADD COLUMN totp_pending_sealed TEXT;
ALTER TABLE admin_2fa_guard ADD COLUMN totp_updated_at INTEGER;
