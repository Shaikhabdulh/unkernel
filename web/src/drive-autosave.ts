// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Pure helpers for per-profile automatic Google Drive backups (disk-only).
// Zero DOM/virtual imports so Node's test runner imports this directly.
import { DEFAULT_PROFILE_ID } from "./profiles.ts";

export const DRIVE_AUTOSAVE_OPTIONS = [0, 5, 15, 30, 60] as const;
export type DriveAutoSaveMinutes = (typeof DRIVE_AUTOSAVE_OPTIONS)[number];

export interface DriveAutoSaveStatus {
	minutes: DriveAutoSaveMinutes;
	state: "off" | "idle" | "saving" | "saved" | "unchanged" | "paused" | "error";
	lastSavedAt: number | null;
	lastCheckedAt: number | null;
	nextRunAt: number | null;
	message: string | null;
}

export interface DriveAutoSaveApi {
	getMinutes(): DriveAutoSaveMinutes;
	setMinutes(minutes: DriveAutoSaveMinutes): void;
	getStatus(): DriveAutoSaveStatus;
	subscribe(listener: (status: DriveAutoSaveStatus) => void): () => void;
}

export const driveAutoSaveKeyForProfile = (id: string): string =>
	id === DEFAULT_PROFILE_ID ? "kw.driveAutoSave" : `kw.p.${id}.driveAutoSave`;

export function normalizeDriveAutoSaveMinutes(raw: unknown): DriveAutoSaveMinutes {
	const n = typeof raw === "number" ? raw : typeof raw === "string" && raw.trim() !== "" ? Number(raw) : 0;
	return (DRIVE_AUTOSAVE_OPTIONS as readonly number[]).includes(n) ? (n as DriveAutoSaveMinutes) : 0;
}

function defaultStorage(): Storage | null {
	try { return typeof localStorage === "undefined" ? null : localStorage; }
	catch { return null; }
}

export function loadDriveAutoSaveMinutes(
	profileId: string,
	storage: Pick<Storage, "getItem"> | null = defaultStorage(),
): DriveAutoSaveMinutes {
	if (!storage) return 0;
	try {
		return normalizeDriveAutoSaveMinutes(storage.getItem(driveAutoSaveKeyForProfile(profileId)));
	} catch {
		return 0;
	}
}

export function saveDriveAutoSaveMinutes(
	profileId: string,
	minutes: DriveAutoSaveMinutes,
	storage: Pick<Storage, "setItem"> | null = defaultStorage(),
): boolean {
	if (!storage) return false;
	try {
		storage.setItem(driveAutoSaveKeyForProfile(profileId), String(normalizeDriveAutoSaveMinutes(minutes)));
		return true;
	} catch {
		return false;
	}
}

/** Lowercase hex SHA-256 digest used to skip uploading unchanged .kwsparse.gz backups. */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
	const buf = await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>);
	const view = new Uint8Array(buf);
	let out = "";
	for (let i = 0; i < view.length; i++) out += view[i]!.toString(16).padStart(2, "0");
	return out;
}

export type AutoSaveSkipReason = "disabled" | "unsigned" | "not-running" | "offline" | "busy" | "backoff";

export function shouldSkipDriveAutoSave(state: {
	minutes: DriveAutoSaveMinutes;
	signedIn: boolean;
	running: boolean;
	online: boolean;
	busy: boolean;
	now: number;
	backoffUntil: number;
}): AutoSaveSkipReason | null {
	if (state.minutes === 0) return "disabled";
	if (!state.signedIn) return "unsigned";
	if (!state.running) return "not-running";
	if (!state.online) return "offline";
	if (state.busy) return "busy";
	if (state.now < state.backoffUntil) return "backoff";
	return null;
}
