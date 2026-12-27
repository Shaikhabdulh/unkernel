// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Page entry: read the configuration from the URL (config.ts), set up the
// chrome (ui.ts, and its React components in components/: the desktop
// replaces index.html's splash), run the
// feature preflight with the SDK's checkSupport() while the boot module
// (boot.ts: wterm, the kernel) loads, and start that module only once the
// preflight passed. A browser without JSPI gets System's Errors with the
// reason and a hint, without downloading the kernel; a boot module that
// fails to load is reported the same way.
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { App } from "./components/App.tsx";
import { LoginGate, type LoginChoice } from "./components/LoginGate.tsx";
import { fetchAuthStatus, getAccessToken, logoutGoogle, startGoogleLogin, type AuthStatus } from "./auth-client.ts";
import { GoogleDriveBackupClient, type DriveBackupSummary } from "./drive-backup.ts";
import { readConfig } from "./config.ts";
import { initDrop } from "./drop.ts";
import { KW } from "./kw.ts";
import { startPresenceHeartbeat } from "./presence.ts";
import { previewEscape } from "./preview.ts";
import { checkSupport } from "./sdk.ts";
import { initTheme } from "./themes/index.ts";
import { browser, createUi } from "./ui.ts";

// A guest page in the preview followed a root-relative link out of
// /vm/<id>/<port>/ and the server sent this page: back under the prefix,
// without booting a second kernel here (preview.ts).
const back = previewEscape();
if (back) {
	location.replace(back);
	await new Promise(() => {});
}

// A macOS window has round bottom corners, which the Dock runs into
// (style.css, .mac-window); a fullscreen window covers the whole screen and
// has none. An iPad reports Macintosh too, with touch points.
if (/Macintosh/.test(navigator.userAgent) && !navigator.maxTouchPoints) {
	const fit = () => document.documentElement.classList.toggle("mac-window",
		!document.fullscreenElement && !matchMedia("(display-mode: fullscreen)").matches && window.outerHeight < screen.height);
	fit();
	addEventListener("resize", fit);
	document.addEventListener("fullscreenchange", fit);
}

const cfg = (KW.config = readConfig());
const ui = createUi(cfg);
KW.ui = ui;
// The desktop theme first (themes/index.ts: a saved one other than the page's own is a chunk to fetch), so the first render is its.
await initTheme();
// Reuse one React root across optional LoginGate and App.
const root = createRoot(document.getElementById("root")!);
// Rendered at once (it replaces index.html's splash), so boot.ts finds the terminal's element.
flushSync(() => root.render(<App />));
initDrop();
startPresenceHeartbeat();

async function preflight(): Promise<boolean> {
	ui.stage("preflight", "active");
	ui.bootStep("Checking the browser");
	let fatalFail: { title: string; why: string } | null = null;
	const need = (id: string, label: string, ok: boolean, why: string, title: string) => {
		ui.check(id, label, ok ? "pass" : "fail", ok ? "yes" : "no", ok ? "" : why);
		if (!ok && !fatalFail) fatalFail = { title, why };
	};
	const B = browser();
	ui.check("browser", "Browser", "info", B.name + (B.v ? ` ${B.v}` : "") + (cfg.mobileUA ? " (mobile)" : ""));
	ui.check("secure", "Secure context", isSecureContext ? "pass" : "info", isSecureContext ? "yes" : `no (${location.protocol}//${location.hostname})`,
		isSecureContext ? "" : "not required: plain http on a LAN address is fine; only the clipboard and device-memory APIs are hidden");
	ui.check("coi", "Cross-origin isolated", "info", crossOriginIsolated ? "yes" : "no",
		"not required; with ?worker=1 it lets input and frames cross through shared memory instead of messages, and several CPUs (?cpus=) need it");
	const devMem = (navigator as Navigator & { deviceMemory?: number }).deviceMemory;
	ui.check("devmem", "Device memory", "info", devMem ? `${devMem} GB` : "unknown", devMem ? "" : isSecureContext ? "API not supported" : "hidden on insecure origins");
	ui.check("mem", "Kernel memory", "info", `${cfg.memMiB} MiB requested`, cfg.memWhy);
	ui.check("cpu", "CPU threads", "info", String(navigator.hardwareConcurrency || "unknown"));
	// Several guest CPUs (?cpus=N, config.ts): what this load boots with, and why not more.
	ui.check("smp", "Guest CPUs", cfg.cpus > 1 ? "pass" : cfg.smpParam < 2 ? "info" : "warn",
		cfg.cpus > 1 ? `${cfg.cpus} (${cfg.resumeCpus ? "the suspended session's" : `?cpus=${cfg.smpParam}`})` : cfg.smpParam > 1 ? `1 (asked for ${cfg.smpParam})` : "1",
		cfg.smpWhy ?? (cfg.cpus > 1 ? "the SMP kernel, each CPU in a Web Worker on one shared memory"
			: cfg.smpBlocked ? `several CPUs are unavailable: ${cfg.smpBlocked}` : "Options, CPUs, boots the SMP kernel on several"));
	ui.check("input", "Input", "info", (cfg.coarse ? "touch" : "mouse/keyboard") + (navigator.maxTouchPoints ? `, ${navigator.maxTouchPoints} touch points` : ""));
	ui.check("viewport", "Viewport", "info", `${innerWidth}×${innerHeight} @${devicePixelRatio || 1}x`);
	ui.check("clipboard", "Clipboard API", navigator.clipboard ? "pass" : "info", navigator.clipboard ? "yes" : "no", navigator.clipboard ? "" : "copy/paste use a manual fallback");
	const uad = (navigator as Navigator & { userAgentData?: { getHighEntropyValues(h: string[]): Promise<{ architecture?: string; bitness?: string }> } }).userAgentData;
	uad?.getHighEntropyValues(["bitness", "architecture"]).then((v) => {
		ui.check("arch", "Architecture", "info", `${v.architecture || "?"} ${v.bitness ? `${v.bitness}-bit` : ""}`);
	}, () => {});
	ui.check("ua", "User agent", "info", "", navigator.userAgent);

	const s = await checkSupport();
	if (cfg.simulate.includes("nojspi")) {
		s.jspi = false;
		s.problems = ["simulated failure (?simulate=nojspi): WebAssembly.Suspending is not defined (no JSPI)"];
	}
	need("wasm", "WebAssembly", s.wasm, "WebAssembly is unavailable (disabled by policy or a very old browser)", "WebAssembly unavailable");
	need("bigint", "BigInt", s.bigint, "BigInt is required for 64-bit WebAssembly values", "Browser too old");
	need("jspi", "JSPI", s.jspi, s.problems.find((p) => /JSPI/.test(p)) ?? s.problems.join("; ") ?? "", "No JSPI (WebAssembly stack switching)");
	const f = fatalFail as { title: string; why: string } | null;
	if (f) {
		ui.stage("preflight", "fail", f.why);
		ui.fail("preflight", f.why, "", { title: f.title });
		return false;
	}
	ui.stage("preflight", "done", "JSPI, BigInt");
	return true;
}

// Errors that happened before this module ran.
for (const e of KW.errors.slice()) ui.onError(e);

const AUTH_MODE_KEY = "kw-auth-mode";

async function awaitLoginChoice(): Promise<LoginChoice | null> {
	const params = new URLSearchParams(location.search);
	const authError = params.get("auth_error");
	const skipByUrl = params.get("local") === "1";
	const savedMode = (() => { try { return sessionStorage.getItem(AUTH_MODE_KEY); } catch { return null; } })();
	if (skipByUrl || (savedMode === "local" && !authError)) {
		// Do not block local boot, but still discover whether Google Sign-In is available for Settings.
		void fetchAuthStatus().then((s) => {
			KW.authConfigured = s.configured;
			if (s.signedIn && s.user) KW.authUser = s.user;
		});
		return { mode: "local" };
	}
	const status: AuthStatus = await fetchAuthStatus();
	KW.authConfigured = status.configured;
	if (!status.configured) return { mode: "local" };
	if (status.signedIn && status.user && savedMode === "google" && !authError) {
		KW.authUser = status.user;
		return { mode: "google", user: status.user };
	}
	let currentStatus = status;
	let backups: DriveBackupSummary[] = [];
	let loadingBackups = status.signedIn;
	let error: string | null = authError ? `Google sign-in failed (${authError}). You can try again or continue locally.` : null;
	let settled = false;
	let reqGen = 0;
	return new Promise<LoginChoice>((resolve) => {
		const renderGate = () => {
			if (settled) return;
			root.render(
				<LoginGate
					status={currentStatus}
					backups={backups}
					loadingBackups={loadingBackups}
					error={error}
					onSignIn={() => startGoogleLogin(location.pathname + location.search)}
					onSignOut={async () => {
						reqGen++;
						await logoutGoogle();
						try { sessionStorage.removeItem(AUTH_MODE_KEY); } catch {}
						currentStatus = { configured: true, signedIn: false };
						backups = [];
						loadingBackups = false;
						error = null;
						KW.authUser = null;
						renderGate();
					}}
					onChoose={(choice) => {
						if (settled) return;
						settled = true;
						reqGen++;
						try { sessionStorage.setItem(AUTH_MODE_KEY, choice.mode); } catch {}
						KW.authUser = choice.mode === "google" ? choice.user : null;
						KW.pendingDriveRestore = choice.mode === "google" ? (choice.restore ?? null) : null;
						resolve(choice);
					}}
				/>,
			);
		};
		renderGate();
		if (status.signedIn) {
			const myGen = ++reqGen;
			const drive = new GoogleDriveBackupClient({ getToken: async (o) => (await getAccessToken(o)).accessToken });
			drive.listBackups().then(
				(list) => {
					if (settled || myGen !== reqGen) return;
					backups = list;
					loadingBackups = false;
					renderGate();
				},
				(e: unknown) => {
					if (settled || myGen !== reqGen) return;
					loadingBackups = false;
					error = (e as Error)?.message ?? String(e);
					renderGate();
				},
			);
		}
	});
}

if (ui.state() !== "error") {
	preflight().then(async (ok) => {
		if (!ok) return;
		const choice = await awaitLoginChoice();
		if (choice) {
			// Ensure App (and #term) is mounted synchronously before boot.ts starts.
			flushSync(() => root.render(<App />));
		}
		ui.bootStep("Loading");
		const timer = setTimeout(() => {
			if (!KW.started) ui.fail("watchdog", "The boot module did not start within 20 s", "No error was reported; module scripts may be blocked or very slow to load.");
		}, 20000);
		let mod: typeof import("./boot.ts");
		try {
			mod = await import("./boot.ts");
		} catch (e) {
			clearTimeout(timer);
			ui.fail("resource", `Failed to load the boot module (boot.ts, wterm and the kernel runtime): ${(e as Error).message}`, (e as Error).stack, { title: "A page script failed to load" });
			return;
		}
		clearTimeout(timer);
		mod.start();
	}, (e: Error) => ui.fail("preflight", `Feature check crashed: ${e.message}`, e.stack));
}
