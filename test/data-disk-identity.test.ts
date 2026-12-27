// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Tests for atomic preserveIdentity in importDataDisk (OPFS backend).
//   node --test test/data-disk-identity.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { encodeKwsparse } from "../js/core/kwsparse.ts";
import { OpfsDisk, type OpfsDiskDir, type OpfsSyncFile } from "../js/core/opfs-disk.ts";
import { importDataDisk } from "../js/web/disk.ts";

function fakeDir(): OpfsDiskDir {
	const files = new Map<string, Uint8Array>();
	return {
		async list() { return [...files.keys()]; },
		async open(name: string, create: boolean): Promise<OpfsSyncFile> {
			if (!files.has(name)) {
				if (!create) throw Object.assign(new Error(`missing ${name}`), { name: "NotFoundError" });
				files.set(name, new Uint8Array(0));
			}
			return {
				read(buf: Uint8Array, { at }: { at: number }) {
					const data = files.get(name)!;
					if (at >= data.length) return 0;
					const n = Math.min(buf.length, data.length - at);
					buf.set(data.subarray(at, at + n));
					return n;
				},
				write(buf: Uint8Array, { at }: { at: number }) {
					const cur = files.get(name)!;
					const need = at + buf.length;
					const next = need > cur.length ? new Uint8Array(need) : cur;
					if (next !== cur) next.set(cur);
					next.set(buf, at);
					files.set(name, next);
					return buf.length;
				},
				getSize() { return files.get(name)!.length; },
				flush() {},
				close() {},
			};
		},
		async remove(name: string) { files.delete(name); },
		async size(name: string) { return files.get(name)?.length ?? 0; },
	};
}

test("importDataDisk preserves uid and gen atomically when preserveIdentity is given (OPFS)", async () => {
	const dir = fakeDir();
	const block = new Uint8Array(4096);
	block[0] = 0x53;
	const bytes = encodeKwsparse({ size: 65536, blocks: [[0, block]] });
	const res = await importDataDisk(bytes, {
		backend: "opfs",
		dir,
		name: "kwdata-u-abc12345",
		preserveIdentity: { uid: "deadbeef01", gen: 7 },
	});
	assert.deepEqual(res, { size: 65536, blocks: 1 });

	const opened = await OpfsDisk.open(dir, { name: "kwdisk:kwdata-u-abc12345-v1" });
	try {
		assert.equal(opened.complete, true);
		assert.equal(opened.uid, "deadbeef01");
		assert.equal(opened.gen, 7);
		const snap = opened.snapshotState();
		assert.equal(snap.gen, 7);
		assert.match(snap.identity, /uid=deadbeef01/);
	} finally {
		opened.close();
	}
});

test("importDataDisk generates a fresh uid and gen 0 when preserveIdentity is omitted (OPFS)", async () => {
	const dir = fakeDir();
	const block = new Uint8Array(4096);
	block[0] = 0xef;
	const bytes = encodeKwsparse({ size: 65536, blocks: [[0, block]] });
	const res = await importDataDisk(bytes, {
		backend: "opfs",
		dir,
		name: "kwdata-u-xyz98765",
	});
	assert.deepEqual(res, { size: 65536, blocks: 1 });
	const opened = await OpfsDisk.open(dir, { name: "kwdisk:kwdata-u-xyz98765-v1" });
	try {
		assert.ok(opened.uid && opened.uid.length >= 16);
		assert.equal(opened.gen, 0);
	} finally {
		opened.close();
	}
});
