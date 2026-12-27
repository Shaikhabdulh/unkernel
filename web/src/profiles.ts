// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Multi-user profile registry and scoped localStorage key helpers (pure module,
// no DOM/virtual imports so Node's test runner imports it directly).
// The "default" profile keeps every legacy storage key ("kwdata", "kw.settings",
// "kw.tailscale") untouched so existing data migrates with zero risk.

export const PROFILES_KEY = "kw.profiles";
export const DEFAULT_PROFILE_ID = "default";
export const DEFAULT_DISK_NAME = "kwdata";

/** The boot/machine setting names (shared with config.ts and archive.ts). */
export const SETTING_NAMES: readonly string[] = [
	"mem", "swap", "append", "net", "wisp", "jit", "verbose", "display", "sound", "mic", "cam",
	"data", "datasize", "distro", "root", "worker", "shared", "cpus", "autosuspend", "askleave",
	"gl", "vk", "tailscale", "tsserver", "tsserverkey", "tshost",
];

export interface ProfileRecord {
	id: string;
	name: string;
	diskName: string;
	createdAt: number;
	lastUsedAt: number;
}

export interface ProfileRegistry {
	activeId: string;
	profiles: ProfileRecord[];
}

const PROFILE_ID_RE = /^[a-z0-9]{8,16}$/;
const SCOPED_KEY_RE = /^kw\.p\.[a-z0-9]{8,16}\.(settings|tailscale|driveAutoSave)$/;

export const isValidProfileId = (id: string): boolean => id === DEFAULT_PROFILE_ID || PROFILE_ID_RE.test(id);

export const diskNameForProfile = (id: string): string =>
	id === DEFAULT_PROFILE_ID ? DEFAULT_DISK_NAME : `${DEFAULT_DISK_NAME}-u-${id}`;

export const settingsKeyForProfile = (id: string): string =>
	id === DEFAULT_PROFILE_ID ? "kw.settings" : `kw.p.${id}.settings`;

export const tailscaleKeyForProfile = (id: string): string =>
	id === DEFAULT_PROFILE_ID ? "kw.tailscale" : `kw.p.${id}.tailscale`;

const defaultRecord = (now = 0): ProfileRecord => ({
	id: DEFAULT_PROFILE_ID,
	name: "Default",
	diskName: DEFAULT_DISK_NAME,
	createdAt: now,
	lastUsedAt: now,
});

function randomProfileId(): string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
	const bytes = new Uint8Array(12);
	crypto.getRandomValues(bytes);
	let out = "";
	for (let i = 0; i < bytes.length; i++) out += alphabet[bytes[i]! % alphabet.length]!;
	return out;
}

/** Create a new profile record with a filesystem/URL-safe ASCII id. */
export function createProfileRecord(name: string, idGen: () => string = randomProfileId, now: number = Date.now()): ProfileRecord {
	const id = idGen();
	if (!PROFILE_ID_RE.test(id)) throw new Error(`invalid profile id: ${id}`);
	const clean = name.trim().slice(0, 64) || "Profile";
	return { id, name: clean, diskName: diskNameForProfile(id), createdAt: now, lastUsedAt: now };
}

function defaultStorage(): Storage | null {
	try { return typeof localStorage === "undefined" ? null : localStorage; }
	catch { return null; }
}

/** Load the registry from storage; always guarantees the "default" profile exists. */
export function loadRegistry(storage: Pick<Storage, "getItem"> | null = defaultStorage()): ProfileRegistry {
	const fallback: ProfileRegistry = { activeId: DEFAULT_PROFILE_ID, profiles: [defaultRecord()] };
	if (!storage) return fallback;
	let parsed: unknown;
	try {
		parsed = JSON.parse(storage.getItem(PROFILES_KEY) ?? "null");
	} catch {
		return fallback;
	}
	if (!parsed || typeof parsed !== "object") return fallback;
	const raw = parsed as { activeId?: unknown; profiles?: unknown };
	const list: ProfileRecord[] = [];
	const seen = new Set<string>();
	if (Array.isArray(raw.profiles)) {
		for (const item of raw.profiles) {
			if (!item || typeof item !== "object") continue;
			const p = item as Partial<ProfileRecord>;
			if (typeof p.id !== "string" || !isValidProfileId(p.id) || seen.has(p.id)) continue;
			seen.add(p.id);
			list.push({
				id: p.id,
				name: typeof p.name === "string" && p.name.trim() ? p.name.trim().slice(0, 64) : (p.id === DEFAULT_PROFILE_ID ? "Default" : p.id),
				diskName: diskNameForProfile(p.id),
				createdAt: typeof p.createdAt === "number" && Number.isFinite(p.createdAt) ? p.createdAt : 0,
				lastUsedAt: typeof p.lastUsedAt === "number" && Number.isFinite(p.lastUsedAt) ? p.lastUsedAt : 0,
			});
		}
	}
	if (!seen.has(DEFAULT_PROFILE_ID)) list.unshift(defaultRecord());
	const activeId = typeof raw.activeId === "string" && list.some((p) => p.id === raw.activeId)
		? raw.activeId
		: DEFAULT_PROFILE_ID;
	return { activeId, profiles: list };
}

/** Persist the registry; returns false when storage refuses. */
export function saveRegistry(reg: ProfileRegistry, storage: Pick<Storage, "setItem"> | null = defaultStorage()): boolean {
	if (!storage) return false;
	try {
		storage.setItem(PROFILES_KEY, JSON.stringify(reg));
		return true;
	} catch {
		return false;
	}
}

/** Resolve active profile from URL ?profile=<id>, falling back to registry activeId then "default". */
export function resolveActiveProfile(
	search: string = typeof location === "undefined" ? "" : location.search,
	storage: Pick<Storage, "getItem"> | null = defaultStorage(),
): { profile: ProfileRecord; warning?: string } {
	const reg = loadRegistry(storage);
	const param = new URLSearchParams(search).get("profile");
	if (param) {
		const found = reg.profiles.find((p) => p.id === param);
		if (found) return { profile: found };
		const active = reg.profiles.find((p) => p.id === reg.activeId) ?? reg.profiles[0]!;
		return { profile: active, warning: `unknown profile "${param}"; using "${active.name}"` };
	}
	const active = reg.profiles.find((p) => p.id === reg.activeId) ?? reg.profiles[0]!;
	return { profile: active };
}

let cachedActiveId: string | null = null;

/** Active profile id for the current page load (memoized so cross-tab activeId writes cannot hijack it). */
export function activeProfileId(): string {
	if (cachedActiveId === null) cachedActiveId = resolveActiveProfile().profile.id;
	return cachedActiveId;
}

/** Reset the memoized active profile id (for unit tests only). */
export function resetActiveProfileCacheForTests(): void {
	cachedActiveId = null;
}

/** Remove scoped localStorage keys for a non-default profile. */
export function deleteProfileLocalKeys(id: string, storage: Pick<Storage, "removeItem"> | null = defaultStorage()): void {
	if (!storage || id === DEFAULT_PROFILE_ID || !isValidProfileId(id)) return;
	try {
		storage.removeItem(settingsKeyForProfile(id));
		storage.removeItem(tailscaleKeyForProfile(id));
		storage.removeItem(`kw.p.${id}.driveAutoSave`);
	} catch {
		/* storage refused */
	}
}

/** Whether reset.html must keep a localStorage key when persistent data disks are preserved. */
export function shouldPreserveLocalKeyOnReset(key: string, wipeDisk: boolean): boolean {
	if (wipeDisk) return false;
	return key === PROFILES_KEY || SCOPED_KEY_RE.test(key);
}
