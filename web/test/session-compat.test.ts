// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for pure snapshot compatibility helpers (no DOM / virtual imports).
//   node --test web/test/session-compat.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { sessionCpus, sessionDbName, sessionMismatch, sessionMismatchDetail, type SessionDevices, type SessionMeta } from "../src/session-compat.ts";

const baseDevices: SessionDevices = {
	display: true,
	sound: true,
	net: true,
	data: true,
	gl: false,
	gpu: false,
	shm: false,
	mic: false,
	cam: false,
};

const baseMeta: SessionMeta = {
	saved: 1766810000000,
	kernelUrl: "/assets/kernel-abc.wasm",
	cpus: 2,
	fingerprint: "Linux 7.4.0+",
	memoryMiB: 512,
	devices: baseDevices,
	disks: [],
	bytes: 1234,
	worker: true,
	distro: { name: "alpine", url: "/distros/alpine-111.erofs" },
};

test("sessionDbName preserves legacy name for default and scopes other profiles", () => {
	assert.equal(sessionDbName(), "kwsnap:session-v2");
	assert.equal(sessionDbName("default"), "kwsnap:session-v2");
	assert.equal(sessionDbName("ab12cd34"), "kwsnap:session-ab12cd34-v2");
});

test("sessionCpus defaults to 1 when absent or invalid", () => {
	assert.equal(sessionCpus({ ...baseMeta, cpus: undefined }), 1);
	assert.equal(sessionCpus({ ...baseMeta, cpus: 0 }), 1);
	assert.equal(sessionCpus(baseMeta), 2);
});

test("sessionMismatchDetail reports structured kind and reason for every mismatch class", () => {
	assert.equal(sessionMismatchDetail(baseMeta, "/assets/kernel-abc.wasm", baseDevices, { name: "alpine", url: "/distros/alpine-111.erofs" }), null);

	const kern = sessionMismatchDetail(baseMeta, "/assets/kernel-new.wasm", baseDevices, { name: "alpine", url: "/distros/alpine-111.erofs" });
	assert.equal(kern?.kind, "kernel");
	assert.match(kern?.reason ?? "", /kernel release/);
	assert.equal(sessionMismatch(baseMeta, "/assets/kernel-new.wasm", baseDevices, { name: "alpine", url: "/distros/alpine-111.erofs" }), kern?.reason);

	const distroBuild = sessionMismatchDetail(baseMeta, "/assets/kernel-abc.wasm", baseDevices, { name: "alpine", url: "/distros/alpine-222.erofs" });
	assert.equal(distroBuild?.kind, "distro");
	assert.match(distroBuild?.reason ?? "", /another build/);

	const distroName = sessionMismatchDetail(baseMeta, "/assets/kernel-abc.wasm", baseDevices, { name: "debian", url: "/distros/debian-1.erofs" });
	assert.equal(distroName?.kind, "distro");

	const dev = sessionMismatchDetail(baseMeta, "/assets/kernel-abc.wasm", { ...baseDevices, net: false }, { name: "alpine", url: "/distros/alpine-111.erofs" });
	assert.equal(dev?.kind, "device");
	assert.match(dev?.reason ?? "", /Network/);
});
