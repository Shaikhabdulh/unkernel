// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for multi-user profile registry and scoped localStorage keys.
//   node --test web/test/profiles.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import {
	DEFAULT_DISK_NAME, DEFAULT_PROFILE_ID, PROFILES_KEY, SETTING_NAMES,
	activeProfileId, createProfileRecord, deleteProfileLocalKeys, diskNameForProfile, isValidProfileId,
	loadRegistry, resetActiveProfileCacheForTests, resolveActiveProfile, saveRegistry, settingsKeyForProfile,
	shouldPreserveLocalKeyOnReset, tailscaleKeyForProfile,
} from "../src/profiles.ts";

function fakeStorage(initial: Record<string, string> = {}) {
	const map = new Map<string, string>(Object.entries(initial));
	return {
		map,
		getItem: (k: string) => map.get(k) ?? null,
		setItem: (k: string, v: string) => { map.set(k, v); },
		removeItem: (k: string) => { map.delete(k); },
	};
}

test("empty or corrupt storage always provides the default profile mapped to kwdata", () => {
	for (const init of [{}, { [PROFILES_KEY]: "{bad json" }, { [PROFILES_KEY]: "null" }] as Record<string, string>[]) {
		const s = fakeStorage(init);
		const reg = loadRegistry(s);
		assert.equal(reg.activeId, DEFAULT_PROFILE_ID);
		assert.equal(reg.profiles.length, 1);
		assert.equal(reg.profiles[0]!.id, DEFAULT_PROFILE_ID);
		assert.equal(reg.profiles[0]!.diskName, DEFAULT_DISK_NAME);
	}
});

test("profile keys preserve legacy names for default and isolate non-default profiles", () => {
	assert.equal(diskNameForProfile("default"), "kwdata");
	assert.equal(diskNameForProfile("ab12cd34"), "kwdata-u-ab12cd34");
	assert.equal(settingsKeyForProfile("default"), "kw.settings");
	assert.equal(settingsKeyForProfile("ab12cd34"), "kw.p.ab12cd34.settings");
	assert.equal(tailscaleKeyForProfile("default"), "kw.tailscale");
	assert.equal(tailscaleKeyForProfile("ab12cd34"), "kw.p.ab12cd34.tailscale");
	assert.equal(isValidProfileId("default"), true);
	assert.equal(isValidProfileId("ab12cd34ef90"), true);
	assert.equal(isValidProfileId("../evil"), false);
	assert.equal(isValidProfileId("AB12CD34"), false);
	assert.ok(SETTING_NAMES.includes("distro") && SETTING_NAMES.includes("mem"));
});

test("resolveActiveProfile prefers valid ?profile=<id> and warns without mutating on unknown id", () => {
	const s = fakeStorage();
	const alice = createProfileRecord("Alice", () => "alice1234", 1000);
	saveRegistry({ activeId: "default", profiles: [loadRegistry(s).profiles[0]!, alice] }, s);

	const picked = resolveActiveProfile("?profile=alice1234", s);
	assert.equal(picked.profile.id, "alice1234");
	assert.equal(picked.warning, undefined);

	const missing = resolveActiveProfile("?profile=missing99", s);
	assert.equal(missing.profile.id, "default");
	assert.match(missing.warning ?? "", /missing99/);
	assert.equal(loadRegistry(s).profiles.length, 2);
});

test("deleteProfileLocalKeys leaves default keys intact and removes only target profile keys", () => {
	const s = fakeStorage({
		"kw.settings": '{"distro":"alpine"}',
		"kw.tailscale": '{"nodes":{}}',
		"kw.p.ab12cd34.settings": '{"distro":"debian"}',
		"kw.p.ab12cd34.tailscale": '{"nodes":{}}',
		"kw.p.zz99yy88.settings": '{"distro":"alpine"}',
	});
	deleteProfileLocalKeys("default", s);
	assert.ok(s.map.has("kw.settings"));
	assert.ok(s.map.has("kw.tailscale"));
	deleteProfileLocalKeys("ab12cd34", s);
	assert.ok(!s.map.has("kw.p.ab12cd34.settings"));
	assert.ok(!s.map.has("kw.p.ab12cd34.tailscale"));
	assert.ok(s.map.has("kw.p.zz99yy88.settings"));
});

test("shouldPreserveLocalKeyOnReset keeps profile registry and scoped keys when not wiping disks", () => {
	assert.equal(shouldPreserveLocalKeyOnReset(PROFILES_KEY, false), true);
	assert.equal(shouldPreserveLocalKeyOnReset("kw.p.ab12cd34.settings", false), true);
	assert.equal(shouldPreserveLocalKeyOnReset("kw.p.ab12cd34.tailscale", false), true);
	assert.equal(shouldPreserveLocalKeyOnReset("kw.font", false), false);
	assert.equal(shouldPreserveLocalKeyOnReset("kw.theme", false), false);
	assert.equal(shouldPreserveLocalKeyOnReset(PROFILES_KEY, true), false);
	assert.equal(shouldPreserveLocalKeyOnReset("kw.p.ab12cd34.settings", true), false);
});

test("activeProfileId is memoized per page load so cross-tab activeId changes do not hijack it", () => {
	const s = fakeStorage();
	const alice = createProfileRecord("Alice", () => "alice1234", 1000);
	const def = loadRegistry(s).profiles[0]!;
	saveRegistry({ activeId: "default", profiles: [def, alice] }, s);
	const origLs = (globalThis as { localStorage?: unknown }).localStorage;
	const origLoc = (globalThis as { location?: unknown }).location;
	(globalThis as { localStorage?: unknown }).localStorage = s;
	(globalThis as { location?: unknown }).location = { search: "" };
	resetActiveProfileCacheForTests();
	try {
		assert.equal(activeProfileId(), "default");
		// Another tab switches activeId in localStorage.
		saveRegistry({ activeId: "alice1234", profiles: [def, alice] }, s);
		assert.equal(activeProfileId(), "default");
	} finally {
		resetActiveProfileCacheForTests();
		(globalThis as { localStorage?: unknown }).localStorage = origLs;
		(globalThis as { location?: unknown }).location = origLoc;
	}
});
