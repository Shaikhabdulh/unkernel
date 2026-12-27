// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for per-profile Google Drive auto-save helpers.
//   node --test web/test/drive-autosave.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import {
	DRIVE_AUTOSAVE_OPTIONS, driveAutoSaveKeyForProfile, enableDriveAutoSaveDefaultIfUnset,
	loadDriveAutoSaveMinutes, normalizeDriveAutoSaveMinutes, saveDriveAutoSaveMinutes,
	sha256Hex, shouldSkipDriveAutoSave,
} from "../src/drive-autosave.ts";

function fakeStorage(initial: Record<string, string> = {}) {
	const map = new Map<string, string>(Object.entries(initial));
	return {
		map,
		getItem: (k: string) => map.get(k) ?? null,
		setItem: (k: string, v: string) => { map.set(k, v); },
		removeItem: (k: string) => { map.delete(k); },
	};
}

test("driveAutoSaveKeyForProfile keeps default key clean and isolates profiles", () => {
	assert.equal(driveAutoSaveKeyForProfile("default"), "kw.driveAutoSave");
	assert.equal(driveAutoSaveKeyForProfile("abc12345"), "kw.p.abc12345.driveAutoSave");
	assert.deepEqual([...DRIVE_AUTOSAVE_OPTIONS], [0, 15]);
});

test("normalize/load/save Drive auto-save interval validates allowed options", () => {
	assert.equal(normalizeDriveAutoSaveMinutes(null), 0);
	assert.equal(normalizeDriveAutoSaveMinutes("15"), 15);
	assert.equal(normalizeDriveAutoSaveMinutes("5"), 0);
	assert.equal(normalizeDriveAutoSaveMinutes(30), 0);

	const s = fakeStorage();
	assert.equal(loadDriveAutoSaveMinutes("default", s), 0);
	assert.equal(saveDriveAutoSaveMinutes("default", 15, s), true);
	assert.equal(loadDriveAutoSaveMinutes("default", s), 15);
	assert.equal(loadDriveAutoSaveMinutes("abc12345", s), 0);
	assert.equal(saveDriveAutoSaveMinutes("abc12345", 15, s), true);
	assert.equal(loadDriveAutoSaveMinutes("abc12345", s), 15);
	assert.equal(saveDriveAutoSaveMinutes("default", 0, s), true);
	assert.equal(loadDriveAutoSaveMinutes("default", s), 0);
});

test("sha256Hex hashes bytes deterministically and changes on mutation", async () => {
	const a = await sha256Hex(new Uint8Array([1, 2, 3, 4]));
	const b = await sha256Hex(new Uint8Array([1, 2, 3, 4]));
	const c = await sha256Hex(new Uint8Array([1, 2, 3, 5]));
	assert.match(a, /^[0-9a-f]{64}$/);
	assert.equal(a, b);
	assert.notEqual(a, c);
});

test("shouldSkipDriveAutoSave handles disabled, offline, busy, unsigned, stopped, and backoff states", () => {
	const base = {
		minutes: 15 as const,
		signedIn: true,
		running: true,
		online: true,
		busy: false,
		now: 1000,
		backoffUntil: 0,
	};
	assert.equal(shouldSkipDriveAutoSave(base), null);
	assert.equal(shouldSkipDriveAutoSave({ ...base, minutes: 0 }), "disabled");
	assert.equal(shouldSkipDriveAutoSave({ ...base, signedIn: false }), "unsigned");
	assert.equal(shouldSkipDriveAutoSave({ ...base, running: false }), "not-running");
	assert.equal(shouldSkipDriveAutoSave({ ...base, online: false }), "offline");
	assert.equal(shouldSkipDriveAutoSave({ ...base, busy: true }), "busy");
	assert.equal(shouldSkipDriveAutoSave({ ...base, backoffUntil: 5000 }), "backoff");
});

test("enableDriveAutoSaveDefaultIfUnset enables 15m only when user has never chosen", () => {
	const s = fakeStorage();
	// Never set -> auto-enables 15m
	assert.equal(enableDriveAutoSaveDefaultIfUnset("default", s), true);
	assert.equal(loadDriveAutoSaveMinutes("default", s), 15);
	// Already 15m -> no-op
	assert.equal(enableDriveAutoSaveDefaultIfUnset("default", s), false);
	// Explicitly turned Off ("0") -> must respect user choice and stay Off
	saveDriveAutoSaveMinutes("default", 0, s);
	assert.equal(enableDriveAutoSaveDefaultIfUnset("default", s), false);
	assert.equal(loadDriveAutoSaveMinutes("default", s), 0);
	// Separate profile still unset -> independently enables 15m
	assert.equal(enableDriveAutoSaveDefaultIfUnset("abc12345", s), true);
	assert.equal(loadDriveAutoSaveMinutes("abc12345", s), 15);
});
