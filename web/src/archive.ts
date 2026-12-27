// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Portable .kwprofile binary framing codec and import planner (pure module).
// Layout (little-endian):
//   0      "KWPROF01" (8 bytes)
//   8      u32 manifestLen (<= MAX_MANIFEST_BYTES)
//   12     UTF-8 JSON ProfileManifest
//   +      u64 diskLen (0 = no disk) + .kwsparse.gz bytes
//   +      u64 snapLen (0 = no snapshot) + encoded snapshot bytes
import { SETTING_NAMES } from "./profiles.ts";
import type { SessionMeta } from "./session-compat.ts";

export const KWPROFILE_MAGIC = "KWPROF01";
export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
const MAGIC_BYTES = new TextEncoder().encode(KWPROFILE_MAGIC);
const SECRET_SETTING_NAMES = new Set(["tailscale", "tsserver", "tsserverkey", "tshost"]);
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export interface ProfileManifest {
	version: 1;
	profileId: string;
	name: string;
	diskName: string;
	distro: string | null;
	distroUrl: string | null;
	exportedAt: number;
	settings: Record<string, string>;
	hasDisk: boolean;
	diskUid?: string;
	diskGen?: number;
	session: Omit<SessionMeta, "fingerprint"> | null;
}

export interface DecodedKwProfile {
	manifest: ProfileManifest;
	disk: Uint8Array | null;
	snapshot: Uint8Array | null;
}

/** True when `bytes` starts with the KWPROF01 header magic. */
export function isKwProfileBytes(bytes: Uint8Array): boolean {
	if (bytes.byteLength < MAGIC_BYTES.byteLength) return false;
	for (let i = 0; i < MAGIC_BYTES.byteLength; i++) {
		if (bytes[i] !== MAGIC_BYTES[i]) return false;
	}
	return true;
}

/** Strip unknown keys and Tailscale fields/secrets before storing in a backup manifest. */
export function sanitizeManifestSettings(settings: Record<string, string>): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(settings)) {
		if (typeof v !== "string") continue;
		if (!SETTING_NAMES.includes(k) || SECRET_SETTING_NAMES.has(k) || k === "net") continue;
		out[k] = v;
	}
	return out;
}

/** Frame manifest, optional gzipped kwsparse disk, and optional encoded snapshot into one Uint8Array. */
export function encodeKwProfile(manifest: ProfileManifest, disk: Uint8Array | null, snapshot: Uint8Array | null = null): Uint8Array {
	const cleanManifest: ProfileManifest = { ...manifest, settings: sanitizeManifestSettings(manifest.settings) };
	const manifestBytes = textEncoder.encode(JSON.stringify(cleanManifest));
	if (manifestBytes.byteLength > MAX_MANIFEST_BYTES) throw new Error(`kwprofile: manifest exceeds ${MAX_MANIFEST_BYTES} bytes`);
	const diskLen = disk?.byteLength ?? 0;
	const snapLen = snapshot?.byteLength ?? 0;
	const total = 8 + 4 + manifestBytes.byteLength + 8 + diskLen + 8 + snapLen;
	const out = new Uint8Array(total);
	const dv = new DataView(out.buffer);
	out.set(MAGIC_BYTES, 0);
	dv.setUint32(8, manifestBytes.byteLength, true);
	let off = 12;
	out.set(manifestBytes, off);
	off += manifestBytes.byteLength;
	dv.setBigUint64(off, BigInt(diskLen), true);
	off += 8;
	if (disk && diskLen > 0) {
		out.set(disk, off);
		off += diskLen;
	}
	dv.setBigUint64(off, BigInt(snapLen), true);
	off += 8;
	if (snapshot && snapLen > 0) out.set(snapshot, off);
	return out;
}

function readSafeLen(dv: DataView, off: number, label: string): number {
	const raw = dv.getBigUint64(off, true);
	if (raw > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`kwprofile: invalid ${label} length`);
	return Number(raw);
}

/** Validate a decoded manifest JSON object (shared by .kwprofile and Drive manifest.json). */
export function validateProfileManifest(rawManifest: unknown): ProfileManifest {
	if (!rawManifest || typeof rawManifest !== "object" || Array.isArray(rawManifest)) {
		throw new Error("kwprofile: manifest must be an object");
	}
	const m = rawManifest as Partial<ProfileManifest>;
	if (m.version !== 1) throw new Error(`kwprofile: unsupported version ${String(m.version)}`);
	if (typeof m.name !== "string" || typeof m.diskName !== "string" || typeof m.profileId !== "string") {
		throw new Error("kwprofile: manifest missing required profile fields");
	}
	let session: ProfileManifest["session"] = null;
	if (m.session !== null && m.session !== undefined) {
		if (typeof m.session !== "object" || Array.isArray(m.session)) throw new Error("kwprofile: invalid session metadata");
		const s = m.session as Record<string, unknown>;
		if (
			typeof s.saved !== "number"
			|| typeof s.kernelUrl !== "string"
			|| typeof s.memoryMiB !== "number"
			|| !s.devices || typeof s.devices !== "object" || Array.isArray(s.devices)
			|| !Array.isArray(s.disks)
		) {
			throw new Error("kwprofile: malformed session metadata");
		}
		session = m.session;
	}
	return {
		version: 1,
		profileId: m.profileId,
		name: m.name,
		diskName: m.diskName,
		distro: typeof m.distro === "string" ? m.distro : null,
		distroUrl: typeof m.distroUrl === "string" ? m.distroUrl : null,
		exportedAt: typeof m.exportedAt === "number" ? m.exportedAt : 0,
		settings: m.settings && typeof m.settings === "object" && !Array.isArray(m.settings)
			? sanitizeManifestSettings(m.settings)
			: {},
		hasDisk: Boolean(m.hasDisk),
		...(typeof m.diskUid === "string" ? { diskUid: m.diskUid } : {}),
		...(typeof m.diskGen === "number" ? { diskGen: m.diskGen } : {}),
		session,
	};
}

/** Validate and decode a `.kwprofile` archive into manifest, optional disk, and optional snapshot views. */
export function decodeKwProfile(bytes: Uint8Array): DecodedKwProfile {
	if (bytes.byteLength < 8 + 4) throw new Error("kwprofile: truncated header");
	if (!isKwProfileBytes(bytes)) throw new Error("not a kwprofile archive (bad magic)");
	const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const manifestLen = dv.getUint32(8, true);
	if (manifestLen === 0 || manifestLen > MAX_MANIFEST_BYTES) {
		throw new Error(`kwprofile: invalid manifest length ${manifestLen}`);
	}
	let off = 12;
	if (off + manifestLen + 8 > bytes.byteLength) throw new Error("kwprofile: truncated manifest");
	let rawManifest: unknown;
	try {
		rawManifest = JSON.parse(textDecoder.decode(bytes.subarray(off, off + manifestLen)));
	} catch {
		throw new Error("kwprofile: invalid manifest JSON");
	}
	const manifest = validateProfileManifest(rawManifest);
	off += manifestLen;
	const diskLen = readSafeLen(dv, off, "disk");
	off += 8;
	if (off + diskLen + 8 > bytes.byteLength) throw new Error("kwprofile: truncated disk payload");
	const disk = diskLen > 0 ? bytes.subarray(off, off + diskLen) : null;
	off += diskLen;
	const snapLen = readSafeLen(dv, off, "snapshot");
	off += 8;
	if (off + snapLen !== bytes.byteLength) throw new Error("kwprofile: archive length mismatch (truncated or trailing bytes)");
	const snapshot = snapLen > 0 ? bytes.subarray(off, off + snapLen) : null;
	return { manifest, disk, snapshot };
}

/**
 * Decide whether an imported archive's live VM snapshot may be restored on
 * `targetDiskName`. Snapshots embed the host store name (`kwdisk:<diskName>-v1`),
 * so cross-diskName imports always drop the snapshot cleanly while keeping files.
 */
export function planArchiveImport(
	manifest: ProfileManifest,
	targetDiskName: string,
	hasSnapshot: boolean,
	hasDisk = true,
): { restoreSnapshot: boolean; preserveIdentity?: { uid: string; gen: number }; snapshotSkipReason?: string } {
	if (!hasSnapshot) return { restoreSnapshot: false };
	if (!hasDisk) {
		return {
			restoreSnapshot: false,
			snapshotSkipReason: "the backup has no data disk payload for the snapshot",
		};
	}
	if (manifest.diskName !== targetDiskName) {
		return {
			restoreSnapshot: false,
			snapshotSkipReason: `it belongs to a different disk identity (${manifest.diskName}; target is ${targetDiskName})`,
		};
	}
	if (!manifest.diskUid || typeof manifest.diskGen !== "number" || !Number.isInteger(manifest.diskGen) || manifest.diskGen < 0) {
		return {
			restoreSnapshot: false,
			snapshotSkipReason: "the backup is missing disk identity metadata (uid/gen)",
		};
	}
	return { restoreSnapshot: true, preserveIdentity: { uid: manifest.diskUid, gen: manifest.diskGen } };
}
