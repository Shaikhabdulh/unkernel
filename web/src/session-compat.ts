// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Pure snapshot metadata types, per-profile database naming, and structured
// compatibility checks (zero DOM or virtual: imports so node --test imports it).
import type { DiskSnapshotState } from "../../js/core/block.ts";

export const SESSION_DB_PREFIX = "kwsnap:session-";
export const SESSION_DB_VERSION = 2;

export type MismatchKind = "kernel" | "cpu" | "distro" | "device" | "disk";

export interface SessionMismatch {
	kind: MismatchKind;
	reason: string;
}

/** What the page needs to decide whether it can resume a snapshot. */
export interface SessionMeta {
	/** Date.now() when it was saved. */
	saved: number;
	/** The page's kernel that ran it, UP or SMP (a hashed asset URL in builds: another release cannot resume it). */
	kernelUrl: string;
	/** CPUs it ran on, which a resume needs (KernelSnapshot.cpus); absent in sessions from before SMP ones: 1. */
	cpus?: number;
	/** Linux's banner of the kernel that saved it. */
	fingerprint: string;
	memoryMiB: number;
	/** The options that decide the machine's devices: a restore needs the same. */
	devices: SessionDevices;
	/** The disks as the snapshot recorded them (identity and write generation). */
	disks: DiskSnapshotState[];
	/** Encoded size in bytes. */
	bytes: number;
	/** What the console showed last (the guest's output, from a line start), shown again on resume. */
	screen?: string;
	/** Saved in worker mode (either mode can resume it). */
	worker: boolean;
	/** The distro image it ran on (its name and URL), or null (?distro=none). */
	distro?: { name: string; url: string } | null;
	/** The guest preview's Browser window open at the suspend. */
	preview?: { port: number; path?: string; shown: boolean; fill?: boolean } | null;
	/** The terminals 1-9 open at the suspend whose sessions are in the snapshot. */
	windows?: Array<{ n: number; name: string; tty: boolean; id: string; win?: number; shown?: boolean }>;
	/** The current terminal at the suspend (0: the console). */
	win?: number;
}

export interface SessionDevices {
	display: boolean;
	sound: boolean;
	net: boolean;
	data: boolean;
	gl?: boolean;
	gpu?: boolean;
	shm?: boolean;
	mic?: boolean;
	cam?: boolean;
}

/** IndexedDB database name for a profile's suspended snapshot ("default" keeps legacy name). */
export function sessionDbName(profileId?: string): string {
	if (!profileId || profileId === "default") return `${SESSION_DB_PREFIX}v${SESSION_DB_VERSION}`;
	return `${SESSION_DB_PREFIX}${profileId}-v${SESSION_DB_VERSION}`;
}

/** The CPUs a session needs (sessions from before SMP ones have none: 1). */
export const sessionCpus = (m: SessionMeta): number => (Number.isInteger(m.cpus) && m.cpus! > 1 ? m.cpus! : 1);

/**
 * Structured reason `m` cannot be resumed with these options, kernel, and
 * distro image, or null if it can.
 */
export function sessionMismatchDetail(
	m: SessionMeta,
	kernelUrl: string | null,
	devices: SessionDevices,
	distro: { name: string; url: string } | null,
): SessionMismatch | null {
	if (m.kernelUrl !== kernelUrl) return { kind: "kernel", reason: "it was saved by another kernel release" };
	const was = m.distro ?? null;
	if ((was?.url ?? null) !== (distro?.url ?? null)) {
		if (was && distro && was.name === distro.name) {
			return { kind: "distro", reason: `it was saved on another build of the ${was.name} image (${was.url}; now ${distro.url})` };
		}
		return {
			kind: "distro",
			reason: `it was saved on ${was ? `the ${was.name} image` : "no distro image"}, this boot runs ${distro ? `the ${distro.name} image` : "none"} (Options, Distro)`,
		};
	}
	const names: Record<keyof SessionDevices, string> = {
		display: "Display", sound: "Sound", net: "Network", data: "Data disk",
		gl: "Guest GL", gpu: "virtio-gpu (?gpu=0)", shm: "kwshm (the Wayland desktop)", mic: "Microphone", cam: "Camera",
	};
	for (const k of Object.keys(names) as Array<keyof SessionDevices>) {
		if (!!m.devices[k] !== !!devices[k]) {
			return { kind: "device", reason: `it was saved with ${names[k]} ${m.devices[k] ? "on" : "off"} (Options)` };
		}
	}
	return null;
}

/** Why `m` cannot be resumed, or null if it can. */
export function sessionMismatch(
	m: SessionMeta,
	kernelUrl: string | null,
	devices: SessionDevices,
	distro: { name: string; url: string } | null,
): string | null {
	return sessionMismatchDetail(m, kernelUrl, devices, distro)?.reason ?? null;
}
