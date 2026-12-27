// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for portable .kwprofile archive framing and import planning.
//   node --test web/test/archive.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import {
	KWPROFILE_MAGIC, MAX_MANIFEST_BYTES, decodeKwProfile, encodeKwProfile,
	isKwProfileBytes, planArchiveImport, sanitizeManifestSettings, type ProfileManifest,
} from "../src/archive.ts";

const baseManifest: ProfileManifest = {
	version: 1,
	profileId: "default",
	name: "Alice",
	diskName: "kwdata",
	distro: "alpine",
	distroUrl: "/distros/alpine-123.erofs",
	exportedAt: 1766810000000,
	settings: { distro: "alpine", mem: "512", cpus: "1" },
	hasDisk: true,
	diskUid: "deadbeef01",
	diskGen: 42,
	session: {
		saved: 1766810000000,
		kernelUrl: "/assets/kernel-1.wasm",
		cpus: 1,
		memoryMiB: 512,
		worker: true,
		devices: { display: true, sound: true, net: true, data: true },
		disks: [],
		bytes: 5,
		distro: { name: "alpine", url: "/distros/alpine-123.erofs" },
	},
};

test("encodeKwProfile and decodeKwProfile round-trip disk + snapshot, disk only, and manifest only", () => {
	const disk = new Uint8Array([1, 2, 3, 4]);
	const snap = new Uint8Array([9, 8, 7, 6, 5]);
	const full = encodeKwProfile(baseManifest, disk, snap);
	assert.equal(isKwProfileBytes(full), true);
	assert.equal(isKwProfileBytes(new Uint8Array([0x1f, 0x8b])), false);
	const decodedFull = decodeKwProfile(full);
	assert.deepEqual(decodedFull.manifest, baseManifest);
	assert.deepEqual(decodedFull.disk, disk);
	assert.deepEqual(decodedFull.snapshot, snap);

	const diskOnly = encodeKwProfile({ ...baseManifest, session: null }, disk, null);
	const decodedDisk = decodeKwProfile(diskOnly);
	assert.deepEqual(decodedDisk.disk, disk);
	assert.equal(decodedDisk.snapshot, null);

	const manifestOnly = encodeKwProfile({ ...baseManifest, hasDisk: false, session: null }, null, null);
	const decodedMeta = decodeKwProfile(manifestOnly);
	assert.equal(decodedMeta.disk, null);
	assert.equal(decodedMeta.snapshot, null);
});

test("decodeKwProfile rejects bad magic, bad version, oversized manifest, truncation, trailing bytes, and bad JSON", () => {
	const valid = encodeKwProfile(baseManifest, new Uint8Array([1, 2]), new Uint8Array([3]));
	// Bad magic
	const badMagic = valid.slice();
	badMagic[0] = 0x58;
	assert.throws(() => decodeKwProfile(badMagic), /magic|kwprofile/i);
	// Truncated
	assert.throws(() => decodeKwProfile(valid.subarray(0, 10)), /truncat/i);
	// Trailing bytes
	const trailing = new Uint8Array(valid.length + 1);
	trailing.set(valid);
	assert.throws(() => decodeKwProfile(trailing), /length|trailing|extra/i);
	// Oversized manifest length
	const huge = new Uint8Array(32);
	huge.set(new TextEncoder().encode(KWPROFILE_MAGIC));
	new DataView(huge.buffer).setUint32(8, MAX_MANIFEST_BYTES + 1, true);
	assert.throws(() => decodeKwProfile(huge), /manifest/i);
	// Version 2
	const badVer = encodeKwProfile({ ...baseManifest, version: 2 as unknown as 1 }, null, null);
	assert.throws(() => decodeKwProfile(badVer), /version/i);
	// Invalid JSON
	const badJsonBody = new TextEncoder().encode("{not-json");
	const badJson = new Uint8Array(8 + 4 + badJsonBody.length + 8 + 8);
	badJson.set(new TextEncoder().encode(KWPROFILE_MAGIC));
	new DataView(badJson.buffer).setUint32(8, badJsonBody.length, true);
	badJson.set(badJsonBody, 12);
	assert.throws(() => decodeKwProfile(badJson), /json|manifest/i);
});

test("sanitizeManifestSettings strips unknown keys and Tailscale server keys", () => {
	const clean = sanitizeManifestSettings({
		distro: "debian",
		mem: "1024",
		cpus: "2",
		tsserverkey: "secret-key",
		tailscale: "on",
		unknown: "drop-me",
		accessToken: "never",
	});
	assert.deepEqual(clean, { distro: "debian", mem: "1024", cpus: "2" });
});

test("planArchiveImport allows snapshot restore only for matching diskName with uid and gen", () => {
	const match = planArchiveImport(baseManifest, "kwdata", true);
	assert.deepEqual(match, { restoreSnapshot: true, preserveIdentity: { uid: "deadbeef01", gen: 42 } });

	const newProfile = planArchiveImport(baseManifest, "kwdata-u-bob12345", true);
	assert.equal(newProfile.restoreSnapshot, false);
	assert.equal(newProfile.preserveIdentity, undefined);
	assert.match(newProfile.snapshotSkipReason ?? "", /different disk identity/i);

	const noId = planArchiveImport({ ...baseManifest, diskUid: undefined, diskGen: undefined }, "kwdata", true);
	assert.equal(noId.restoreSnapshot, false);
	assert.match(noId.snapshotSkipReason ?? "", /missing disk identity/i);

	const noSnap = planArchiveImport(baseManifest, "kwdata", false);
	assert.deepEqual(noSnap, { restoreSnapshot: false });

	const snapNoDisk = planArchiveImport(baseManifest, "kwdata", true, false);
	assert.equal(snapNoDisk.restoreSnapshot, false);
	assert.match(snapNoDisk.snapshotSkipReason ?? "", /no data disk/i);
});

test("decodeKwProfile rejects malformed session object inside manifest", () => {
	const bad = encodeKwProfile({ ...baseManifest, session: { invalid: true } as unknown as ProfileManifest["session"] }, new Uint8Array([1]), new Uint8Array([2]));
	assert.throws(() => decodeKwProfile(bad), /session/i);
});
