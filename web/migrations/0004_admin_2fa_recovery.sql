-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
-- Single-use HMAC-SHA256-hashed 2FA recovery keys on admin_2fa_guard.
-- Plaintext recovery keys are shown once and never stored in D1.
-- Apply with:
--   npx wrangler d1 execute unkernel-access --remote --file migrations/0004_admin_2fa_recovery.sql --yes

ALTER TABLE admin_2fa_guard ADD COLUMN totp_recovery_hashes TEXT;
