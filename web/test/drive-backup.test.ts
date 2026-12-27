// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for Google Drive appDataFolder backup-only client.
//   node --test web/test/drive-backup.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { DriveApiError, GoogleDriveBackupClient } from "../src/drive-backup.ts";
import type { ProfileManifest } from "../src/archive.ts";

const sampleManifest: ProfileManifest = {
	version: 1,
	profileId: "default",
	name: "Default",
	diskName: "kwdata",
	distro: "alpine",
	distroUrl: "/distros/alpine-1.erofs",
	exportedAt: 1766810000000,
	settings: { distro: "alpine", mem: "512" },
	hasDisk: true,
	diskUid: "abc123",
	diskGen: 5,
	session: null,
};

interface FakeFile {
	id: string;
	name: string;
	appProperties: Record<string, string>;
	bytes: Uint8Array;
	modifiedTime: string;
}

function fakeDriveServer() {
	let seq = 1;
	const files = new Map<string, FakeFile>();
	const calls: Array<{ method: string; url: string; auth: string | null }> = [];
	const handler: typeof fetch = async (input, init) => {
		const url = new URL(String(input));
		const method = init?.method ?? "GET";
		const auth = new Headers(init?.headers).get("authorization");
		calls.push({ method, url: url.toString(), auth });

		if (url.pathname === "/drive/v3/files" && method === "GET") {
			const list = [...files.values()].map((f) => ({
				id: f.id,
				name: f.name,
				size: String(f.bytes.byteLength),
				modifiedTime: f.modifiedTime,
				appProperties: f.appProperties,
			}));
			list.push({ id: "other-1", name: "unrelated.txt", size: "4", modifiedTime: "2026-01-01T00:00:00Z", appProperties: {} });
			return Response.json({ files: list });
		}

		const mediaMatch = /^\/drive\/v3\/files\/([^/]+)$/.exec(url.pathname);
		if (mediaMatch && method === "GET" && url.searchParams.get("alt") === "media") {
			const f = files.get(mediaMatch[1]!);
			if (!f) return new Response("not found", { status: 404 });
			return new Response(f.bytes as Uint8Array<ArrayBuffer>, { status: 200 });
		}
		if (mediaMatch && method === "DELETE") {
			files.delete(mediaMatch[1]!);
			return new Response(null, { status: 204 });
		}

		if (url.pathname.startsWith("/upload/drive/v3/files")) {
			const patchId = /^\/upload\/drive\/v3\/files\/([^/]+)$/.exec(url.pathname)?.[1];
			const bodyBytes: Uint8Array = init?.body instanceof Uint8Array
				? init.body
				: new TextEncoder().encode(String(init?.body ?? ""));
			// Extract metadata JSON and raw payload bytes from multipart/related body.
			const latin = Buffer.from(bodyBytes).toString("latin1");
			const jsonMatch = /Content-Type: application\/json[^\r\n]*\r\n\r\n(\{[^\r\n]*\})/.exec(latin);
			const meta = jsonMatch ? JSON.parse(jsonMatch[1]!) as { name: string; appProperties: Record<string, string> } : { name: "file", appProperties: {} };
			const marker = "Content-Type: application/octet-stream\r\n\r\n";
			const idx = latin.indexOf(marker);
			const endBoundary = latin.lastIndexOf("\r\n--");
			const id = patchId ?? `f${seq++}`;
			const existing = patchId ? files.get(patchId) : undefined;
			const bytes: Uint8Array = idx >= 0 && endBoundary > idx
				? bodyBytes.slice(idx + marker.length, endBoundary)
				: new Uint8Array(0);
			const rec: FakeFile = {
				id,
				name: existing?.name ?? meta.name,
				appProperties: existing?.appProperties ?? meta.appProperties,
				bytes,
				modifiedTime: new Date().toISOString(),
			};
			files.set(id, rec);
			return Response.json({ id, name: rec.name, size: String(bytes.byteLength), modifiedTime: rec.modifiedTime, appProperties: rec.appProperties });
		}

		return new Response("unhandled", { status: 500 });
	};
	return { files, calls, fetchImpl: handler };
}

test("saveBackup, listBackups, and loadBackup round-trip and update via PATCH instead of duplicating", async () => {
	const srv = fakeDriveServer();
	const client = new GoogleDriveBackupClient({ getToken: async () => "tok1", fetchImpl: srv.fetchImpl });
	const disk = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0x42]);
	const snap = new Uint8Array([0x53, 0x4e, 0x41, 0x50]);

	const saved = await client.saveBackup(sampleManifest, disk, snap);
	assert.equal(saved.profileId, "default");
	assert.ok(saved.manifestFileId && saved.diskFileId && saved.snapshotFileId);

	const list = await client.listBackups();
	assert.equal(list.length, 1);
	assert.equal(list[0]!.profileId, "default");
	assert.equal(list[0]!.diskBytes, disk.byteLength);
	assert.equal(list[0]!.snapshotBytes, snap.byteLength);

	// Update without snapshot writes a new disk atomically, commits manifest pointing to it, and deletes superseded files.
	const updated = await client.saveBackup({ ...sampleManifest, diskGen: 6 }, disk, null);
	assert.equal(updated.manifestFileId, saved.manifestFileId);
	assert.notEqual(updated.diskFileId, saved.diskFileId);
	assert.equal(updated.snapshotFileId, undefined);
	assert.ok(srv.calls.some((c) => c.method === "PATCH"));
	assert.ok(srv.calls.some((c) => c.method === "DELETE"));

	const loaded = await client.loadBackup(updated);
	assert.equal(loaded.manifest.diskGen, 6);
	assert.deepEqual(loaded.disk, disk);
	assert.equal(loaded.snapshot, null);
});

test("retries once with forced token refresh on HTTP 401", async () => {
	const srv = fakeDriveServer();
	let refreshed = 0;
	let first = true;
	const client = new GoogleDriveBackupClient({
		getToken: async (opts) => {
			if (opts?.forceRefresh) { refreshed++; return "fresh-tok"; }
			return "stale-tok";
		},
		fetchImpl: async (input, init) => {
			if (first) {
				first = false;
				return new Response(JSON.stringify({ error: { message: "expired" } }), { status: 401 });
			}
			return srv.fetchImpl(input, init);
		},
	});
	const list = await client.listBackups();
	assert.deepEqual(list, []);
	assert.equal(refreshed, 1);
});

test("surfaces DriveApiError with quota=true on 429 or 403 rateLimitExceeded without deleting", async () => {
	let deletes = 0;
	const client = new GoogleDriveBackupClient({
		getToken: async () => "tok",
		fetchImpl: async (_input, init) => {
			if (init?.method === "DELETE") deletes++;
			return new Response(JSON.stringify({ error: { errors: [{ reason: "rateLimitExceeded" }], message: "Quota exceeded" } }), { status: 403 });
		},
	});
	await assert.rejects(
		() => client.listBackups(),
		(err: unknown) => err instanceof DriveApiError && err.status === 403 && err.quota === true,
	);
	assert.equal(deletes, 0);
});

test("saveBackup truncates non-ASCII kwName within Drive's 124 UTF-8 byte appProperties limit", async () => {
	const seenProps: Array<Record<string, string>> = [];
	const srv = fakeDriveServer();
	const client = new GoogleDriveBackupClient({
		getToken: async () => "tok",
		fetchImpl: async (input, init) => {
			if (init?.body instanceof Uint8Array) {
				const latin = Buffer.from(init.body).toString("latin1");
				const jsonMatch = /Content-Type: application\/json[^\r\n]*\r\n\r\n(\{[^\r\n]*\})/.exec(latin);
				if (jsonMatch) {
					const meta = JSON.parse(Buffer.from(jsonMatch[1]!, "latin1").toString("utf8")) as { appProperties?: Record<string, string> };
					if (meta.appProperties) seenProps.push(meta.appProperties);
				}
			}
			return srv.fetchImpl(input, init);
		},
	});
	const longEmojiName = "🚀日本語".repeat(30);
	await client.saveBackup({ ...sampleManifest, name: longEmojiName }, new Uint8Array([1, 2, 3]), null);
	assert.ok(seenProps.length > 0);
	const enc = new TextEncoder();
	for (const props of seenProps) {
		for (const [k, v] of Object.entries(props)) {
			assert.ok(enc.encode(k).byteLength + enc.encode(v).byteLength <= 124, `${k} exceeds 124 bytes`);
		}
	}
});

test("saveBackup leaves previous manifest intact when disk upload fails mid-update", async () => {
	const srv = fakeDriveServer();
	let failNextUpload = false;
	const client = new GoogleDriveBackupClient({
		getToken: async () => "tok",
		fetchImpl: async (input, init) => {
			if (failNextUpload && String(input).includes("/upload/drive/v3/files")) {
				failNextUpload = false;
				return new Response(JSON.stringify({ error: { message: "quota" } }), { status: 429 });
			}
			return srv.fetchImpl(input, init);
		},
	});
	const firstDisk = new Uint8Array([1, 2, 3]);
	const first = await client.saveBackup(sampleManifest, firstDisk, null);
	failNextUpload = true;
	await assert.rejects(() => client.saveBackup({ ...sampleManifest, diskGen: 99 }, new Uint8Array([9, 9, 9]), null), DriveApiError);
	const after = await client.listBackups();
	assert.equal(after.length, 1);
	assert.equal(after[0]!.manifestFileId, first.manifestFileId);
	const loaded = await client.loadBackup(after[0]!);
	assert.equal(loaded.manifest.diskGen, 5);
	assert.deepEqual(loaded.disk, firstDisk);
});

test("loadBackup rejects malformed manifest JSON missing required fields", async () => {
	const client = new GoogleDriveBackupClient({
		getToken: async () => "tok",
		fetchImpl: async () => new Response(JSON.stringify({ version: 2 }), { status: 200 }),
	});
	await assert.rejects(
		() => client.loadBackup({
			profileId: "default", name: "Default", exportedAt: 0, diskBytes: 1, snapshotBytes: 0,
			distro: null, manifestFileId: "m1", diskFileId: "d1",
		}),
		/version|manifest/i,
	);
});

test("deleteBackup removes manifest first, sweeps orphaned files for the same profileId, and ignores 404", async () => {
	const deletedOrder: string[] = [];
	const client = new GoogleDriveBackupClient({
		getToken: async () => "tok",
		fetchImpl: async (input, init) => {
			const url = new URL(String(input));
			if ((init?.method ?? "GET") === "GET" && url.pathname === "/drive/v3/files") {
				return Response.json({
					files: [
						{ id: "m1", name: "manifest.json", appProperties: { kwProfileId: "default", kwKind: "manifest" } },
						{ id: "d-orphan", name: "data.kwsparse.gz", appProperties: { kwProfileId: "default", kwKind: "disk" } },
						{ id: "other", name: "data.kwsparse.gz", appProperties: { kwProfileId: "other123", kwKind: "disk" } },
					],
				});
			}
			assert.equal(init?.method, "DELETE");
			const id = url.pathname.split("/").pop()!;
			deletedOrder.push(id);
			return new Response(null, { status: id === "d1" ? 404 : 204 });
		},
	});
	await client.deleteBackup({
		profileId: "default", name: "Default", exportedAt: 1000, diskBytes: 10, snapshotBytes: 5,
		distro: "debian", manifestFileId: "m1", diskFileId: "d1", snapshotFileId: "s1",
	});
	assert.equal(deletedOrder[0], "m1");
	assert.ok(deletedOrder.includes("d1"));
	assert.ok(deletedOrder.includes("s1"));
	assert.ok(deletedOrder.includes("d-orphan"));
	assert.ok(!deletedOrder.includes("other"));
});
