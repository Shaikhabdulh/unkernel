// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Backup-only Google Drive REST v3 client (uses hidden appDataFolder).
// Stores each profile as flat files tagged with appProperties (no nested
// folders) and uses ~3-6 API calls per save/restore. Zero DOM/virtual imports.
import { sanitizeManifestSettings, validateProfileManifest, type DecodedKwProfile, type ProfileManifest } from "./archive.ts";

const DRIVE_API = "https://www.googleapis.com/drive/v3/files";
const DRIVE_UPLOAD = "https://www.googleapis.com/upload/drive/v3/files";
const MULTIPART_LIMIT = 4 * 1024 * 1024;
const enc = new TextEncoder();
const dec = new TextDecoder();

export interface DriveBackupSummary {
	profileId: string;
	name: string;
	exportedAt: number;
	diskBytes: number;
	snapshotBytes: number;
	distro: string | null;
	manifestFileId: string;
	diskFileId: string;
	snapshotFileId?: string;
}

interface DriveFileEntry {
	id: string;
	name: string;
	size?: string;
	modifiedTime?: string;
	appProperties?: Record<string, string>;
}

export class DriveApiError extends Error {
	readonly status: number;
	readonly quota: boolean;
	constructor(message: string, status: number, quota = false) {
		super(message);
		this.name = "DriveApiError";
		this.status = status;
		this.quota = quota;
	}
}

function truncateUtf8(s: string, maxBytes: number): string {
	let out = "";
	let bytes = 0;
	for (const ch of s) {
		const n = enc.encode(ch).byteLength;
		if (bytes + n > maxBytes) break;
		out += ch;
		bytes += n;
	}
	return out;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
	let total = 0;
	for (const p of parts) total += p.byteLength;
	const out = new Uint8Array(total);
	let off = 0;
	for (const p of parts) {
		out.set(p, off);
		off += p.byteLength;
	}
	return out;
}

function isQuotaError(status: number, body: string): boolean {
	if (status === 429) return true;
	if (status === 403 && /rateLimitExceeded|userRateLimitExceeded|quotaExceeded|dailyLimitExceeded/i.test(body)) return true;
	return false;
}

export interface GoogleDriveBackupClientOptions {
	getToken: (opts?: { forceRefresh?: boolean }) => Promise<string>;
	fetchImpl?: typeof fetch;
}

/** Backup-only Google Drive client scoped to appDataFolder. */
export class GoogleDriveBackupClient {
	#getToken: (opts?: { forceRefresh?: boolean }) => Promise<string>;
	#fetch: typeof fetch;

	constructor(opts: GoogleDriveBackupClientOptions) {
		this.#getToken = opts.getToken;
		this.#fetch = opts.fetchImpl ?? fetch;
	}

	async #request(url: string, init: RequestInit = {}, retried = false): Promise<Response> {
		const token = await this.#getToken(retried ? { forceRefresh: true } : undefined);
		const headers = new Headers(init.headers);
		headers.set("authorization", `Bearer ${token}`);
		const res = await this.#fetch(url, { ...init, headers });
		if (res.status === 401 && !retried) return this.#request(url, init, true);
		if (!res.ok) {
			const text = await res.text().catch(() => "");
			const quota = isQuotaError(res.status, text);
			const msg = quota
				? "Google Drive rate limit or quota exceeded; please try again later"
				: `Google Drive request failed (${res.status})${text ? `: ${text.slice(0, 200)}` : ""}`;
			throw new DriveApiError(msg, res.status, quota);
		}
		return res;
	}

	async #listRaw(): Promise<DriveFileEntry[]> {
		const q = encodeURIComponent("trashed = false");
		const fields = encodeURIComponent("files(id,name,size,modifiedTime,appProperties)");
		const res = await this.#request(`${DRIVE_API}?spaces=appDataFolder&q=${q}&fields=${fields}&pageSize=100`);
		const body = await res.json() as { files?: DriveFileEntry[] };
		return Array.isArray(body.files) ? body.files : [];
	}

	/** List all unkernel backups found in appDataFolder (honoring manifest pointers when present). */
	async listBackups(): Promise<DriveBackupSummary[]> {
		const files = await this.#listRaw();
		const byId = new Map(files.map((f) => [f.id, f]));
		const groups = new Map<string, { manifest?: DriveFileEntry; disk?: DriveFileEntry; snapshot?: DriveFileEntry }>();
		for (const f of files) {
			const pid = f.appProperties?.kwProfileId;
			const kind = f.appProperties?.kwKind;
			if (!pid || (kind !== "manifest" && kind !== "disk" && kind !== "snapshot")) continue;
			const g = groups.get(pid) ?? {};
			const prev = g[kind];
			if (!prev || (Date.parse(f.modifiedTime ?? "") || 0) >= (Date.parse(prev.modifiedTime ?? "") || 0)) g[kind] = f;
			groups.set(pid, g);
		}
		const out: DriveBackupSummary[] = [];
		for (const [profileId, g] of groups) {
			if (!g.manifest) continue;
			const p = g.manifest.appProperties ?? {};
			const disk = (p.kwDiskFileId ? byId.get(p.kwDiskFileId) : undefined) ?? g.disk;
			if (!disk) continue;
			const snap = p.kwSnapshotFileId ? byId.get(p.kwSnapshotFileId) : (p.kwSnapshotFileId === "" ? undefined : g.snapshot);
			out.push({
				profileId,
				name: p.kwName || profileId,
				exportedAt: Number(p.kwExportedAt) || (g.manifest.modifiedTime ? Date.parse(g.manifest.modifiedTime) : 0),
				diskBytes: Number(disk.size ?? 0) || 0,
				snapshotBytes: Number(snap?.size ?? 0) || 0,
				distro: p.kwDistro || null,
				manifestFileId: g.manifest.id,
				diskFileId: disk.id,
				...(snap ? { snapshotFileId: snap.id } : {}),
			});
		}
		out.sort((a, b) => b.exportedAt - a.exportedAt);
		return out;
	}

	async #uploadFile(
		existingId: string | undefined,
		name: string,
		contentType: string,
		bytes: Uint8Array,
		appProperties: Record<string, string>,
	): Promise<DriveFileEntry> {
		const meta: Record<string, unknown> = existingId
			? { name, appProperties }
			: { name, parents: ["appDataFolder"], appProperties };
		const method = existingId ? "PATCH" : "POST";

		if (bytes.byteLength <= MULTIPART_LIMIT) {
			const boundary = `kw_${Math.random().toString(36).slice(2)}_${Date.now()}`;
			const head = enc.encode(
				`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(meta)}\r\n` +
				`--${boundary}\r\nContent-Type: ${contentType}\r\n\r\n`,
			);
			const tail = enc.encode(`\r\n--${boundary}--`);
			const body = concatBytes([head, bytes, tail]);
			const url = existingId
				? `${DRIVE_UPLOAD}/${encodeURIComponent(existingId)}?uploadType=multipart&fields=id,name,size,modifiedTime,appProperties`
				: `${DRIVE_UPLOAD}?uploadType=multipart&fields=id,name,size,modifiedTime,appProperties`;
			const res = await this.#request(url, {
				method,
				headers: { "content-type": `multipart/related; boundary=${boundary}` },
				body: body as Uint8Array<ArrayBuffer>,
			});
			return await res.json() as DriveFileEntry;
		}

		// Resumable upload for blobs > 4 MiB.
		const startUrl = existingId
			? `${DRIVE_UPLOAD}/${encodeURIComponent(existingId)}?uploadType=resumable&fields=id,name,size,modifiedTime,appProperties`
			: `${DRIVE_UPLOAD}?uploadType=resumable&fields=id,name,size,modifiedTime,appProperties`;
		const initRes = await this.#request(startUrl, {
			method,
			headers: {
				"content-type": "application/json; charset=UTF-8",
				"x-upload-content-type": contentType,
				"x-upload-content-length": String(bytes.byteLength),
			},
			body: JSON.stringify(meta),
		});
		const uploadUrl = initRes.headers.get("location");
		if (!uploadUrl) throw new DriveApiError("Google Drive did not return a resumable upload URL", 502);
		const putRes = await this.#request(uploadUrl, {
			method: "PUT",
			headers: { "content-type": contentType },
			body: bytes as Uint8Array<ArrayBuffer>,
		});
		return await putRes.json() as DriveFileEntry;
	}

	/**
	 * Upload a profile backup atomically: write new disk/snapshot files first,
	 * commit manifest.json pointing at them via appProperties, then delete old
	 * superseded files best-effort. A mid-upload failure never corrupts the
	 * previous good backup.
	 */
	async saveBackup(
		manifest: ProfileManifest,
		disk: Uint8Array,
		snapshot: Uint8Array | null = null,
		onProgress?: (step: string) => void,
	): Promise<DriveBackupSummary> {
		const cleanManifest: ProfileManifest = { ...manifest, settings: sanitizeManifestSettings(manifest.settings) };
		const existing = (await this.listBackups()).find((b) => b.profileId === cleanManifest.profileId);
		const baseProps = {
			kwProfileId: cleanManifest.profileId,
			kwName: truncateUtf8(cleanManifest.name, 110),
			kwDistro: truncateUtf8(cleanManifest.distro ?? "", 100),
			kwExportedAt: String(cleanManifest.exportedAt),
		};

		onProgress?.("Uploading data disk…");
		const diskFile = await this.#uploadFile(undefined, "data.kwsparse.gz", "application/octet-stream", disk, {
			...baseProps,
			kwKind: "disk",
		});

		let snapFile: DriveFileEntry | undefined;
		if (snapshot && snapshot.byteLength > 0) {
			onProgress?.("Uploading session snapshot…");
			snapFile = await this.#uploadFile(undefined, "session.kwsnap", "application/octet-stream", snapshot, {
				...baseProps,
				kwKind: "snapshot",
			});
		}

		onProgress?.("Saving manifest…");
		const manifestBytes = enc.encode(JSON.stringify(cleanManifest));
		const manifestFile = await this.#uploadFile(existing?.manifestFileId, "manifest.json", "application/octet-stream", manifestBytes, {
			...baseProps,
			kwKind: "manifest",
			kwDiskFileId: diskFile.id,
			kwSnapshotFileId: snapFile?.id ?? "",
		});

		// Clean up superseded files only after manifest commit succeeded.
		if (existing?.diskFileId && existing.diskFileId !== diskFile.id) {
			await this.#request(`${DRIVE_API}/${encodeURIComponent(existing.diskFileId)}`, { method: "DELETE" }).catch(() => {});
		}
		if (existing?.snapshotFileId && existing.snapshotFileId !== snapFile?.id) {
			await this.#request(`${DRIVE_API}/${encodeURIComponent(existing.snapshotFileId)}`, { method: "DELETE" }).catch(() => {});
		}

		return {
			profileId: cleanManifest.profileId,
			name: cleanManifest.name,
			exportedAt: cleanManifest.exportedAt,
			diskBytes: disk.byteLength,
			snapshotBytes: snapshot?.byteLength ?? 0,
			distro: cleanManifest.distro,
			manifestFileId: manifestFile.id,
			diskFileId: diskFile.id,
			...(snapFile ? { snapshotFileId: snapFile.id } : {}),
		};
	}

	async #download(fileId: string): Promise<Uint8Array> {
		const res = await this.#request(`${DRIVE_API}/${encodeURIComponent(fileId)}?alt=media`);
		return new Uint8Array(await res.arrayBuffer());
	}

	/** Download and validate manifest, disk (.kwsparse.gz), and optional snapshot bytes from Drive. */
	async loadBackup(summary: DriveBackupSummary, onProgress?: (step: string) => void): Promise<DecodedKwProfile> {
		onProgress?.("Downloading manifest…");
		const manifestBytes = await this.#download(summary.manifestFileId);
		let raw: unknown;
		try {
			raw = JSON.parse(dec.decode(manifestBytes));
		} catch {
			throw new Error("Drive backup manifest is not valid JSON");
		}
		const manifest = validateProfileManifest(raw);
		onProgress?.("Downloading data disk…");
		const disk = await this.#download(summary.diskFileId);
		let snapshot: Uint8Array | null = null;
		if (summary.snapshotFileId) {
			onProgress?.("Downloading session snapshot…");
			snapshot = await this.#download(summary.snapshotFileId);
		}
		return { manifest, disk, snapshot };
	}

	/**
	 * Delete all Drive files belonging to a backup summary (manifest first,
	 * plus any orphaned disk/snapshot files tagged with the same profileId).
	 */
	async deleteBackup(summary: DriveBackupSummary): Promise<void> {
		const orderedIds: string[] = [];
		const seen = new Set<string>();
		const push = (id: string | undefined) => {
			if (id && !seen.has(id)) {
				seen.add(id);
				orderedIds.push(id);
			}
		};
		push(summary.manifestFileId);
		push(summary.diskFileId);
		push(summary.snapshotFileId);
		try {
			const files = await this.#listRaw();
			for (const f of files) {
				if (f.appProperties?.kwProfileId === summary.profileId) push(f.id);
			}
		} catch {
			// Still proceed with the known IDs from the summary.
		}
		for (const id of orderedIds) {
			try {
				await this.#request(`${DRIVE_API}/${encodeURIComponent(id)}`, { method: "DELETE" });
			} catch (e) {
				if (e instanceof DriveApiError && e.status === 404) continue;
				throw e;
			}
		}
	}
}
