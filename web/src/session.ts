// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Per-profile suspended session storage in IndexedDB ("kwsnap:session-v2" for
// "default", "kwsnap:session-<profileId>-v2" for additional profiles). One
// session per profile: "meta" and "bytes" (a Blob of the encoded snapshot) are
// written in one strict transaction and deleted together.
import { decodeSnapshot, encodeSnapshot, type KernelSnapshot } from "./sdk.ts";
import {
	SESSION_DB_PREFIX, SESSION_DB_VERSION, sessionCpus, sessionDbName,
	sessionMismatch, sessionMismatchDetail,
	type MismatchKind, type SessionDevices, type SessionMeta, type SessionMismatch,
} from "./session-compat.ts";

export {
	sessionCpus, sessionDbName, sessionMismatch, sessionMismatchDetail,
	type MismatchKind, type SessionDevices, type SessionMeta, type SessionMismatch,
};

const STORE = "session";
let oldDropped = false;

/** Delete legacy default-profile databases (kwsnap:session-v1), once per page. */
function dropOldDbs(): void {
	if (oldDropped) return;
	oldDropped = true;
	for (let v = 1; v < SESSION_DB_VERSION; v++) {
		try { indexedDB.deleteDatabase(`${SESSION_DB_PREFIX}v${v}`); } catch { /* ignore */ }
	}
}

const reqP = <T>(r: IDBRequest<T>): Promise<T> =>
	new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });

function openDb(profileId?: string): Promise<IDBDatabase> {
	if (!profileId || profileId === "default") dropOldDbs();
	const name = sessionDbName(profileId);
	return new Promise((resolve, reject) => {
		const r = indexedDB.open(name, 1);
		r.onupgradeneeded = () => { r.result.createObjectStore(STORE); };
		r.onsuccess = () => resolve(r.result);
		r.onerror = () => reject(r.error);
	});
}

/** One transaction; `signal` aborts it (a commit given up: nothing of it is kept). */
async function run<T>(profileId: string | undefined, mode: IDBTransactionMode, fn: (s: IDBObjectStore) => Promise<T> | T, signal?: AbortSignal): Promise<T> {
	const db = await openDb(profileId);
	const abort = () => { try { tx?.abort(); } catch { /* finished already */ } };
	let tx: IDBTransaction | undefined;
	try {
		signal?.throwIfAborted();
		tx = db.transaction(STORE, mode, mode === "readwrite" ? { durability: "strict" } : undefined);
		const t = tx;
		const done = new Promise<void>((resolve, reject) => {
			t.oncomplete = () => resolve();
			t.onerror = t.onabort = () => reject(t.error ?? (signal?.aborted ? signal.reason : new DOMException("IndexedDB transaction aborted", "AbortError")));
		});
		signal?.addEventListener("abort", abort, { once: true });
		const r = await fn(t.objectStore(STORE));
		await done;
		return r;
	} finally {
		signal?.removeEventListener("abort", abort);
		db.close();
	}
}

/** The saved session's meta for `profileId`, or null. */
export async function sessionInfo(profileId?: string): Promise<SessionMeta | null> {
	if (typeof indexedDB === "undefined") return null;
	const m = await run(profileId, "readonly", (s) => reqP(s.get("meta")));
	return m && typeof m === "object" && typeof (m as SessionMeta).saved === "number" ? m as SessionMeta : null;
}

/** The saved snapshot for `profileId`, decoded. */
export async function loadSession(profileId?: string): Promise<KernelSnapshot> {
	const b = await run(profileId, "readonly", (s) => reqP(s.get("bytes")));
	if (!(b instanceof Blob)) throw new Error("the suspended session has no snapshot data");
	return decodeSnapshot(new Uint8Array(await b.arrayBuffer()));
}

/** Read the saved session's meta and encoded bytes without decoding full guest memory. */
export async function loadSessionRaw(profileId?: string): Promise<{ meta: SessionMeta; bytes: Uint8Array } | null> {
	if (typeof indexedDB === "undefined") return null;
	const res = await run(profileId, "readonly", async (s) => {
		const [m, b] = await Promise.all([reqP(s.get("meta")), reqP(s.get("bytes"))]);
		return { m, b };
	});
	if (!res.m || typeof res.m !== "object" || typeof (res.m as SessionMeta).saved !== "number") return null;
	if (!(res.b instanceof Blob)) return null;
	return { meta: res.m as SessionMeta, bytes: new Uint8Array(await res.b.arrayBuffer()) };
}

/** Encode and keep `snap` (replacing any saved session) in one strict transaction. */
export async function saveSession(
	snap: KernelSnapshot,
	meta: Omit<SessionMeta, "fingerprint" | "memoryMiB" | "cpus" | "disks" | "bytes">,
	signal?: AbortSignal,
	profileId?: string,
): Promise<number> {
	const bytes = encodeSnapshot(snap);
	const blob = new Blob([bytes as Uint8Array<ArrayBuffer>]);
	const full: SessionMeta = { ...meta, fingerprint: snap.fingerprint, memoryMiB: snap.memory.byteLength / 1048576, cpus: snap.cpus ?? 1, disks: snap.disks, bytes: bytes.length };
	await run(profileId, "readwrite", (s) => {
		s.put(blob, "bytes");
		s.put(full, "meta");
	}, signal);
	return bytes.length;
}

/** Store already-encoded snapshot bytes and metadata atomically without decoding guest memory. */
export async function saveSessionRaw(bytes: Uint8Array, meta: SessionMeta, profileId?: string): Promise<void> {
	const blob = new Blob([bytes as Uint8Array<ArrayBuffer>]);
	const full: SessionMeta = { ...meta, bytes: bytes.byteLength };
	await run(profileId, "readwrite", (s) => {
		s.put(blob, "bytes");
		s.put(full, "meta");
	});
}

/** Forget the saved session for `profileId`; with `saved`, only if it matches SessionMeta.saved. */
export async function clearSession(saved?: number, profileId?: string): Promise<void> {
	if (typeof indexedDB === "undefined") return;
	await run(profileId, "readwrite", async (s) => {
		if (saved !== undefined && (await reqP(s.get("meta")) as SessionMeta | undefined)?.saved !== saved) return;
		s.clear();
	});
}

/** Delete a profile's snapshot database completely. */
export async function deleteSessionDb(profileId: string): Promise<void> {
	if (typeof indexedDB === "undefined") return;
	await new Promise<void>((resolve, reject) => {
		const r = indexedDB.deleteDatabase(sessionDbName(profileId));
		r.onsuccess = () => resolve();
		r.onerror = () => reject(r.error);
		r.onblocked = () => resolve();
	});
}

/** What the console showed of the guest, to show again on resume: the last `max` characters, from a line start. */
export class ScreenTail {
	#chunks: string[] = [];
	#length = 0;
	readonly max: number;
	constructor(max = 65536) {
		this.max = max;
	}
	push(t: string): void {
		this.#chunks.push(t);
		this.#length += t.length;
		while (this.#length - this.#chunks[0]!.length >= this.max) this.#length -= this.#chunks.shift()!.length;
	}
	text(): string {
		const all = this.#chunks.join("");
		if (all.length <= this.max) return all;
		const from = all.indexOf("\n", all.length - this.max);
		return from < 0 ? all.slice(-this.max) : all.slice(from + 1);
	}
}
