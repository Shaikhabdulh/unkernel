// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// ProfileStorage seam: isolates multi-user profile management, local backups,
// and future cloud backends behind one small contract.
import {
	decodeKwProfile, encodeKwProfile, isKwProfileBytes, planArchiveImport,
	sanitizeManifestSettings, type DecodedKwProfile, type ProfileManifest,
} from "./archive.ts";
import {
	DEFAULT_PROFILE_ID, activeProfileId, createProfileRecord, deleteProfileLocalKeys,
	loadRegistry, saveRegistry, settingsKeyForProfile, type ProfileRecord,
} from "./profiles.ts";
import type { SessionMeta } from "./session-compat.ts";

export interface ImportResult {
	profile: ProfileRecord;
	restoredDisk: boolean;
	restoredSnapshot: boolean;
	snapshotSkipReason?: string;
}

export interface ProfileStorage {
	list(): Promise<ProfileRecord[]>;
	getActiveId(): string;
	setActiveId(id: string): void;
	create(name: string): Promise<ProfileRecord>;
	rename(id: string, name: string): Promise<ProfileRecord>;
	remove(id: string): Promise<void>;
	exportArchive(id: string, opts?: { includeSnapshot?: boolean }): Promise<Blob>;
	importArchive(file: Blob | Uint8Array, opts?: { targetProfileId?: string; name?: string }): Promise<ImportResult>;
	importDecodedArchive?(decoded: DecodedKwProfile, opts?: { targetProfileId?: string; name?: string }): Promise<ImportResult>;
}

export interface ExportedDiskData {
	bytes: Uint8Array;
	uid?: string;
	gen?: number;
}

export interface LocalStorageDeps {
	storage?: Storage | null;
	/** Acquire/check a profile's disk lock; returns release callback or null if held elsewhere. */
	tryLockDisk(diskName: string): Promise<(() => void) | null>;
	/** Delete persisted data disk stores (IDB and/or OPFS) for `diskName`. */
	deleteDisk(diskName: string): Promise<void>;
	/** Delete snapshot DB for `profileId`. */
	deleteSnapshotDb(profileId: string): Promise<void>;
	/** Export a profile's disk (gzipped kwsparse bytes + snapshot identity). */
	exportDisk(profile: ProfileRecord, includeSnapshot: boolean): Promise<ExportedDiskData | null>;
	/** Optional full-payload export (lets boot.ts run hold+sync and attach sealed uid/gen atomically). */
	exportPayload?(profile: ProfileRecord, includeSnapshot: boolean): Promise<{ manifest: ProfileManifest; disk: Uint8Array | null; snapshot: Uint8Array | null }>;
	/** Read a profile's encoded snapshot + meta (without decoding full memory). */
	readSnapshot(profileId: string): Promise<{ meta: SessionMeta; bytes: Uint8Array } | null>;
	/** Write imported disk bytes (atomically preserving uid/gen when supplied). */
	importDisk(diskName: string, bytes: Uint8Array, preserveIdentity?: { uid: string; gen: number }): Promise<void>;
	/** Write imported snapshot bytes + meta. */
	writeSnapshot(profileId: string, bytes: Uint8Array, meta: SessionMeta): Promise<void>;
	/** Clear any existing snapshot for `profileId`. */
	clearSnapshot(profileId: string): Promise<void>;
}

/** Browser-local implementation backed by localStorage registry + injected disk/snapshot hooks. */
export function createLocalBrowserStorage(deps: LocalStorageDeps): ProfileStorage {
	const store = () => (deps.storage !== undefined ? deps.storage : (typeof localStorage === "undefined" ? null : localStorage));

	const readSettings = (id: string): Record<string, string> => {
		const s = store();
		if (!s) return {};
		try {
			const v: unknown = JSON.parse(s.getItem(settingsKeyForProfile(id)) ?? "{}");
			return v && typeof v === "object" ? sanitizeManifestSettings(v as Record<string, string>) : {};
		} catch {
			return {};
		}
	};

	const writeSettings = (id: string, settings: Record<string, string>): void => {
		const s = store();
		if (!s) return;
		const clean = sanitizeManifestSettings(settings);
		try {
			if (Object.keys(clean).length) s.setItem(settingsKeyForProfile(id), JSON.stringify(clean));
			else s.removeItem(settingsKeyForProfile(id));
		} catch {
			/* storage refused */
		}
	};

	return {
		async list() {
			return loadRegistry(store()).profiles;
		},

		getActiveId() {
			return activeProfileId();
		},

		setActiveId(id: string) {
			const reg = loadRegistry(store());
			if (!reg.profiles.some((p) => p.id === id)) throw new Error(`unknown profile: ${id}`);
			const now = Date.now();
			const profiles = reg.profiles.map((p) => (p.id === id ? { ...p, lastUsedAt: now } : p));
			saveRegistry({ activeId: id, profiles }, store());
		},

		async create(name: string) {
			const reg = loadRegistry(store());
			const rec = createProfileRecord(name);
			saveRegistry({ activeId: reg.activeId, profiles: [...reg.profiles, rec] }, store());
			return rec;
		},

		async rename(id: string, name: string) {
			const reg = loadRegistry(store());
			const clean = name.trim().slice(0, 64);
			if (!clean) throw new Error("profile name cannot be empty");
			let updated: ProfileRecord | undefined;
			const profiles = reg.profiles.map((p) => {
				if (p.id !== id) return p;
				updated = { ...p, name: clean };
				return updated;
			});
			if (!updated) throw new Error(`unknown profile: ${id}`);
			saveRegistry({ activeId: reg.activeId, profiles }, store());
			return updated;
		},

		async remove(id: string) {
			if (id === DEFAULT_PROFILE_ID) throw new Error("the default profile cannot be deleted");
			const reg = loadRegistry(store());
			const target = reg.profiles.find((p) => p.id === id);
			if (!target) throw new Error(`unknown profile: ${id}`);
			const release = await deps.tryLockDisk(target.diskName);
			if (!release) throw new Error(`profile "${target.name}" is open in another tab`);
			try {
				await deps.deleteDisk(target.diskName);
				await deps.deleteSnapshotDb(target.id);
				deleteProfileLocalKeys(target.id, store());
				const remaining = reg.profiles.filter((p) => p.id !== id);
				const activeId = reg.activeId === id ? DEFAULT_PROFILE_ID : reg.activeId;
				saveRegistry({ activeId, profiles: remaining }, store());
			} finally {
				release();
			}
		},

		async exportArchive(id: string, opts: { includeSnapshot?: boolean } = {}) {
			const reg = loadRegistry(store());
			const profile = reg.profiles.find((p) => p.id === id);
			if (!profile) throw new Error(`unknown profile: ${id}`);
			const includeSnapshot = Boolean(opts.includeSnapshot);
			if (deps.exportPayload) {
				const { manifest, disk, snapshot } = await deps.exportPayload(profile, includeSnapshot);
				if (!includeSnapshot && disk) return new Blob([disk as Uint8Array<ArrayBuffer>], { type: "application/gzip" });
				const framed = encodeKwProfile(manifest, disk, snapshot);
				return new Blob([framed as Uint8Array<ArrayBuffer>], { type: "application/octet-stream" });
			}
			const disk = await deps.exportDisk(profile, includeSnapshot);
			const snap = includeSnapshot ? await deps.readSnapshot(id) : null;
			if (!includeSnapshot && disk) return new Blob([disk.bytes as Uint8Array<ArrayBuffer>], { type: "application/gzip" });
			const settings = readSettings(id);
			const sessionMeta = snap ? (({ fingerprint: _fp, ...rest }) => rest)(snap.meta) : null;
			const manifest: ProfileManifest = {
				version: 1,
				profileId: profile.id,
				name: profile.name,
				diskName: profile.diskName,
				distro: settings.distro ?? snap?.meta.distro?.name ?? null,
				distroUrl: snap?.meta.distro?.url ?? null,
				exportedAt: Date.now(),
				settings,
				hasDisk: Boolean(disk),
				...(disk?.uid ? { diskUid: disk.uid } : {}),
				...(typeof disk?.gen === "number" ? { diskGen: disk.gen } : {}),
				session: sessionMeta,
			};
			const framed = encodeKwProfile(manifest, disk?.bytes ?? null, snap?.bytes ?? null);
			return new Blob([framed as Uint8Array<ArrayBuffer>], { type: "application/octet-stream" });
		},

		async importDecodedArchive(decoded: DecodedKwProfile, opts: { targetProfileId?: string; name?: string } = {}) {
			const reg = loadRegistry(store());
			let target: ProfileRecord;
			let createdNew = false;
			if (opts.targetProfileId) {
				const found = reg.profiles.find((p) => p.id === opts.targetProfileId);
				if (!found) throw new Error(`unknown profile: ${opts.targetProfileId}`);
				target = found;
			} else {
				target = createProfileRecord(opts.name || decoded.manifest.name);
				createdNew = true;
			}
			const release = await deps.tryLockDisk(target.diskName);
			if (!release) throw new Error(`profile "${target.name}" is open in another tab`);
			try {
				const plan = planArchiveImport(
					decoded.manifest,
					target.diskName,
					Boolean(decoded.snapshot && decoded.manifest.session),
					Boolean(decoded.disk),
				);
				let restoredDisk = false;
				if (decoded.disk) {
					await deps.importDisk(target.diskName, decoded.disk, plan.preserveIdentity);
					restoredDisk = true;
				}
				if (Object.keys(decoded.manifest.settings).length > 0) {
					writeSettings(target.id, decoded.manifest.settings);
				}
				if (createdNew) {
					saveRegistry({ activeId: reg.activeId, profiles: [...reg.profiles, target] }, store());
				}
				let restoredSnapshot = false;
				let snapshotSkipReason = plan.snapshotSkipReason;
				if (plan.restoreSnapshot && decoded.snapshot && decoded.manifest.session) {
					try {
						const meta: SessionMeta = { ...decoded.manifest.session, fingerprint: "" };
						await deps.writeSnapshot(target.id, decoded.snapshot, meta);
						restoredSnapshot = true;
					} catch (e) {
						snapshotSkipReason = `could not save the session snapshot (${(e as Error)?.message ?? e})`;
						await deps.clearSnapshot(target.id).catch(() => {});
					}
				} else {
					await deps.clearSnapshot(target.id).catch(() => {});
				}
				return {
					profile: target,
					restoredDisk,
					restoredSnapshot,
					...(snapshotSkipReason ? { snapshotSkipReason } : {}),
				};
			} finally {
				release();
			}
		},

		async importArchive(file: Blob | Uint8Array, opts: { targetProfileId?: string; name?: string } = {}) {
			const bytes = file instanceof Uint8Array ? file : new Uint8Array(await file.arrayBuffer());
			if (isKwProfileBytes(bytes)) {
				const decoded = decodeKwProfile(bytes);
				return this.importDecodedArchive!(decoded, opts);
			}
			const reg = loadRegistry(store());
			let target: ProfileRecord;
			let createdNew = false;
			if (opts.targetProfileId) {
				const found = reg.profiles.find((p) => p.id === opts.targetProfileId);
				if (!found) throw new Error(`unknown profile: ${opts.targetProfileId}`);
				target = found;
			} else {
				target = createProfileRecord(opts.name || "Imported");
				createdNew = true;
			}
			const release = await deps.tryLockDisk(target.diskName);
			if (!release) throw new Error(`profile "${target.name}" is open in another tab`);
			try {
				await deps.importDisk(target.diskName, bytes);
				await deps.clearSnapshot(target.id);
				if (createdNew) saveRegistry({ activeId: reg.activeId, profiles: [...reg.profiles, target] }, store());
				return { profile: target, restoredDisk: true, restoredSnapshot: false };
			} finally {
				release();
			}
		},
	};
}
