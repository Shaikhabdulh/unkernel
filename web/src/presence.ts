// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Lightweight tab presence ping for /admin's live-user counter. Uses a random
// per-tab ID in sessionStorage (no tracking cookie, never passed to Linux).

const SID_KEY = "kw-presence-sid";
const HEARTBEAT_MS = 3 * 60_000;
const VISIBILITY_MIN_GAP_MS = 60_000;

let started = false;
let lastPingAt = 0;

function getSessionId(): string {
	try {
		const existing = sessionStorage.getItem(SID_KEY);
		if (existing && /^[A-Za-z0-9_-]{16,64}$/.test(existing)) return existing;
		const bytes = new Uint8Array(16);
		crypto.getRandomValues(bytes);
		const sid = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
		sessionStorage.setItem(SID_KEY, sid);
		return sid;
	} catch {
		const bytes = new Uint8Array(16);
		crypto.getRandomValues(bytes);
		return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
	}
}

export function startPresenceHeartbeat(): void {
	if (started) return;
	started = true;
	const sid = getSessionId();

	const ping = (force = false) => {
		if (!force && document.visibilityState !== "visible") return;
		lastPingAt = Date.now();
		void fetch("/api/presence", {
			method: "POST",
			credentials: "same-origin",
			cache: "no-store",
			keepalive: true,
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ sid }),
		}).catch(() => {});
	};

	ping(true);
	setInterval(() => ping(false), HEARTBEAT_MS);
	document.addEventListener("visibilitychange", () => {
		if (document.visibilityState === "visible" && Date.now() - lastPingAt >= VISIBILITY_MIN_GAP_MS) {
			ping(false);
		}
	});
	addEventListener("pagehide", () => {
		try {
			const blob = new Blob([JSON.stringify({ sid, leave: true })], { type: "application/json" });
			navigator.sendBeacon?.("/api/presence", blob);
		} catch {}
	});
}
