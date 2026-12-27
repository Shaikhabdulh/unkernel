// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Standalone server-rendered read-only /admin page and optional TOTP 2FA gate.
// Uses strict nonce CSP and DOM textContent rendering so untrusted user names,
// emails, or user agents can never execute script.
import { isAdminSession, type D1DatabaseLike } from "./access-db.ts";
import { isAdmin2faVerified, resolveAdminTotp } from "./admin-handler.ts";
import { parseCookies, unsealCookie, type AuthEnv, type AuthSession } from "./auth-crypto.ts";
import { emitObsLog, reqCountry } from "./obs-log.ts";
import type { AdminTotpConfig } from "./totp.ts";

const AUTH_COOKIE = "kw_auth";
const NO_TOTP: AdminTotpConfig = { configured: false, key: null };

function esc(s: string): string {
	return s
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;")
		.replaceAll("'", "&#39;");
}

function makeNonce(): string {
	const b = new Uint8Array(16);
	crypto.getRandomValues(b);
	let bin = "";
	for (let i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]!);
	return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function htmlResponse(html: string, status: number, nonce: string): Response {
	return new Response(html, {
		status,
		headers: {
			"content-type": "text/html; charset=utf-8",
			"cache-control": "no-store",
			"x-content-type-options": "nosniff",
			"x-frame-options": "DENY",
			"referrer-policy": "no-referrer",
			"content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
		},
	});
}

const BASE_CSS = `
:root{color-scheme:dark light;--bg:#090b0f;--surface:#11151b;--surface2:#161b23;--line:#222833;--fg:#e8edf4;--muted:#98a3b3;--faint:#687385;--accent:#60a5fa;--ok:#22c55e;--ok-bg:#10291a;--warn:#f59e0b;--warn-bg:#2a200e;--warn-line:#6a4e17;--err:#f87171;--err-bg:#2b1416;--err-line:#6b262d;--bar-si:#22c55e;--bar-so:#f59e0b;--bar-rf:#60a5fa;--badge:#19202b}
@media(prefers-color-scheme:light){:root{--bg:#f4f6f9;--surface:#ffffff;--surface2:#f8fafc;--line:#d8dfe8;--fg:#141a21;--muted:#4d5866;--faint:#6e7887;--accent:#2563eb;--ok:#15803d;--ok-bg:#dcfce7;--warn:#b45309;--warn-bg:#fef3c7;--warn-line:#f59e0b;--err:#b91c1c;--err-bg:#fee2e2;--err-line:#ef4444;--bar-si:#16a34a;--bar-so:#d97706;--bar-rf:#3b82f6;--badge:#eef2f7}}
*{box-sizing:border-box}
body{margin:0;font:13.5px/1.45 ui-sans-serif,system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:1240px;margin:0 auto;padding:22px 16px 48px}
.gate{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:18px 20px}
.gate .card{width:100%;max-width:420px}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.logo{width:28px;height:28px;border-radius:8px;background:color-mix(in srgb,var(--accent) 18%,var(--surface));border:1px solid color-mix(in srgb,var(--accent) 45%,transparent);display:inline-flex;align-items:center;justify-content:center;font:700 13px/1 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--accent)}
h1{font-size:17px;margin:0;letter-spacing:-.015em}
h2{font-size:13.5px;margin:0;font-weight:600}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.muted{color:var(--muted)}
.faint{color:var(--faint);font-size:11.5px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;background:var(--badge);border:1px solid var(--line);font-size:11px;font-weight:500;color:var(--muted);white-space:nowrap}
.badge-ro{color:var(--accent);border-color:color-mix(in srgb,var(--accent) 40%,transparent)}
.badge-ok{color:var(--ok);background:var(--ok-bg);border-color:color-mix(in srgb,var(--ok) 40%,transparent)}
.badge-warn{color:var(--warn);background:var(--warn-bg);border-color:color-mix(in srgb,var(--warn) 45%,transparent)}
.badge-si{color:var(--ok);background:var(--ok-bg);border-color:color-mix(in srgb,var(--ok) 35%,transparent)}
.badge-so{color:var(--warn);background:var(--warn-bg);border-color:color-mix(in srgb,var(--warn) 35%,transparent)}
.badge-rf{color:var(--accent);background:color-mix(in srgb,var(--accent) 12%,transparent);border-color:color-mix(in srgb,var(--accent) 30%,transparent)}
.dot{width:7px;height:7px;border-radius:999px;background:var(--faint);display:inline-block;flex-shrink:0}
.dot-live{background:var(--ok);box-shadow:0 0 0 0 color-mix(in srgb,var(--ok) 60%,transparent);animation:pulse 2s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--ok) 55%,transparent)}70%{box-shadow:0 0 0 6px transparent}100%{box-shadow:0 0 0 0 transparent}}
.btn{display:inline-flex;align-items:center;gap:6px;padding:6px 11px;border-radius:8px;border:1px solid var(--line);background:var(--surface);color:var(--fg);font:inherit;font-size:12px;font-weight:500;text-decoration:none;cursor:pointer;white-space:nowrap}
.btn:hover{border-color:var(--accent)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn-primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn-active{border-color:var(--accent);background:color-mix(in srgb,var(--accent) 15%,transparent);color:var(--accent)}
.pills{display:inline-flex;flex-wrap:wrap;gap:4px;background:var(--bg);border:1px solid var(--line);border-radius:9px;padding:2px}
.pill{border:none;background:transparent;color:var(--muted);padding:4px 10px;border-radius:6px;font:inherit;font-size:12px;font-weight:500;cursor:pointer}
.pill:hover{color:var(--fg)}
.pill.on{background:var(--surface2);color:var(--fg);box-shadow:0 0 0 1px var(--line)}
input,select{padding:6px 10px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--fg);font:inherit;font-size:12.5px}
input:focus,select:focus{outline:none;border-color:var(--accent)}
.otp-input{width:100%;font:600 26px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.35em;text-align:center;padding:12px 14px;border-radius:10px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;margin-bottom:14px}
.kpi{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.kpi-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.kpi-label{font-size:11.5px;color:var(--muted);font-weight:500}
.kpi-val{font-size:26px;font-weight:650;margin-top:4px;letter-spacing:-.02em;font-variant-numeric:tabular-nums;line-height:1.15}
.kpi-sub{font-size:11.5px;color:var(--faint);margin-top:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.grid2{display:grid;grid-template-columns:minmax(0,2.2fr) minmax(240px,1fr);gap:12px;margin-bottom:16px}
@media(max-width:860px){.grid2{grid-template-columns:1fr}}
.chart-wrap{display:flex;align-items:flex-end;gap:4px;height:112px;padding:8px 0 4px;border-bottom:1px solid var(--line)}
.bar-col{flex:1;min-width:6px;height:100%;display:flex;flex-direction:column;justify-content:flex-end;gap:1px;position:relative;cursor:default}
.bar-seg{width:100%;border-radius:2px 2px 0 0;min-height:0;transition:opacity .15s}
.bar-col:hover .bar-seg{opacity:.78}
.bar-si{background:var(--bar-si)}
.bar-so{background:var(--bar-so)}
.bar-rf{background:var(--bar-rf)}
.chart-axis{display:flex;justify-content:space-between;font-size:10.5px;color:var(--faint);margin-top:5px}
.legend{display:flex;align-items:center;gap:12px;font-size:11px;color:var(--muted)}
.legend i{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:4px;vertical-align:middle}
.ctry-list{display:flex;flex-direction:column;gap:8px;margin-top:10px}
.ctry-row{display:grid;grid-template-columns:34px 1fr 48px;align-items:center;gap:8px;font-size:12px}
.ctry-track{height:8px;border-radius:999px;background:var(--bg);overflow:hidden;border:1px solid var(--line)}
.ctry-fill{height:100%;background:var(--accent);border-radius:999px}
.btn-danger{border-color:color-mix(in srgb,var(--err) 45%,transparent);color:var(--err)}
.btn-danger:hover{background:var(--err-bg);border-color:var(--err)}
.qr-box{display:inline-flex;padding:10px;border-radius:12px;background:#fff;border:1px solid var(--line);margin:10px auto}
.qr-box svg{width:200px;height:200px;display:block}
.secret-row{display:flex;align-items:center;gap:8px;background:var(--bg);border:1px solid var(--line);border-radius:9px;padding:7px 10px;margin:8px 0 12px}
.secret-row code{flex:1;font:600 12.5px/1.3 ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all;letter-spacing:.06em;color:var(--fg)}
.rec-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:12px 0}
.rec-code{padding:8px 10px;border-radius:8px;border:1px solid var(--line);background:var(--bg);font:600 13px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;text-align:center;letter-spacing:.08em}
.link-btn{background:none;border:none;color:var(--accent);font:inherit;font-size:12px;cursor:pointer;padding:0;text-decoration:underline}
.modal-bg{position:fixed;inset:0;z-index:50;display:flex;align-items:center;justify-content:center;padding:16px;background:color-mix(in srgb,var(--bg) 72%,transparent);backdrop-filter:blur(4px)}
.modal-bg.hidden{display:none}
.modal{width:100%;max-width:420px;background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:18px 20px;box-shadow:0 24px 60px rgba(0,0,0,.45)}
.banner{margin-bottom:14px;padding:10px 14px;border-radius:10px;font-size:12.5px;border:1px solid var(--warn-line);background:var(--warn-bg);color:var(--warn)}
.banner-err{border-color:var(--err-line);background:var(--err-bg);color:var(--err)}
.section{margin-top:18px}
.toolbar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px}
.tbl-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:12px;background:var(--surface)}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:middle;white-space:nowrap}
tr:last-child td{border-bottom:none}
th{color:var(--muted);font-weight:500;font-size:11px;text-transform:uppercase;letter-spacing:.03em;background:var(--surface2)}
tbody tr.clickable{cursor:pointer}
tbody tr.clickable:hover{background:color-mix(in srgb,var(--accent) 7%,transparent)}
.user-cell{display:flex;align-items:center;gap:9px}
.avatar{width:28px;height:28px;border-radius:999px;display:inline-flex;align-items:center;justify-content:center;font-size:11px;font-weight:650;color:#fff;flex-shrink:0}
.num{font-variant-numeric:tabular-nums;text-align:right}
th.num{text-align:right}
.pager{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:8px;font-size:12px;color:var(--muted)}
.chip{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:999px;background:var(--badge);border:1px solid var(--line);font-size:11.5px}
details.db-info{margin-top:22px;border:1px solid var(--line);border-radius:12px;background:var(--surface);padding:10px 14px}
details.db-info summary{cursor:pointer;font-weight:600;font-size:12.5px;color:var(--muted);list-style:none}
details.db-info summary::-webkit-details-marker{display:none}
details.db-info[open] summary{margin-bottom:10px;color:var(--fg)}
details.db-info table td,details.db-info table th{white-space:normal;padding:7px 10px}
footer{margin-top:16px;font-size:11.5px;color:var(--faint)}
.hidden{display:none}
`;

function gateHtml(title: string, message: string, actionsHtml: string): string {
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · unkernel Admin</title><style>${BASE_CSS}</style></head>
<body><div class="gate"><main class="card">
<div class="row" style="justify-content:space-between;margin-bottom:12px"><div class="brand"><span class="logo">uk</span><h1>unkernel Admin</h1></div><span class="badge badge-ro">Read-only</span></div>
<h2 style="margin-bottom:6px">${esc(title)}</h2>
<p class="muted" style="margin:0 0 16px">${esc(message)}</p>
<div class="row">${actionsHtml}</div>
</main></div></body></html>`;
}

function twoFaGateHtml(adminEmail: string, nonce: string, allowRecovery: boolean): string {
	const recoveryToggle = allowRecovery
		? `<div style="margin-top:10px;text-align:center"><button id="toggle-mode" type="button" class="link-btn">Lost your phone? Use a recovery key</button></div>`
		: "";
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>2FA verification · unkernel Admin</title><style>${BASE_CSS}</style></head>
<body><div class="gate"><main class="card">
<div class="row" style="justify-content:space-between;margin-bottom:12px"><div class="brand"><span class="logo">uk</span><h1>unkernel Admin</h1></div><span class="badge badge-ok">2FA required</span></div>
<p id="gate-desc" class="muted" style="margin:0 0 6px">Enter the 6-digit code from your authenticator app to unlock the admin dashboard.</p>
<p class="faint mono" style="margin:0 0 16px">${esc(adminEmail)}</p>
<div id="err" class="banner banner-err hidden" role="alert"></div>
<input id="totp-code" class="otp-input" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000" aria-label="6-digit authenticator code" autofocus>
<input id="rec-code" class="otp-input hidden" type="text" autocomplete="off" maxlength="9" placeholder="XXXX-XXXX" aria-label="One-time recovery key" style="font-size:20px;letter-spacing:.18em;text-transform:uppercase">
<div class="row" style="justify-content:space-between;margin-top:14px">
	<a class="btn" href="/">Back to unkernel</a>
	<button id="totp-submit" type="button" class="btn btn-primary">Verify &amp; Unlock</button>
</div>
${recoveryToggle}
<p class="faint" style="margin:14px 0 0">Stays unlocked for 12 hours on this browser (HttpOnly, SameSite=Strict cookie). Locks for 15 min after 5 wrong codes.</p>
</main></div>
<script nonce="${nonce}">
(function () {
	var input = document.getElementById("totp-code");
	var recInput = document.getElementById("rec-code");
	var desc = document.getElementById("gate-desc");
	var toggle = document.getElementById("toggle-mode");
	var btn = document.getElementById("totp-submit");
	var err = document.getElementById("err");
	var useRecovery = false;
	var busy = false;
	function showErr(msg) {
		if (!msg) { err.className = "banner banner-err hidden"; err.textContent = ""; return; }
		err.className = "banner banner-err";
		err.textContent = msg;
	}
	if (toggle) {
		toggle.addEventListener("click", function () {
			useRecovery = !useRecovery;
			showErr("");
			if (useRecovery) {
				input.className = "otp-input hidden";
				recInput.className = "otp-input";
				desc.textContent = "Enter one of your single-use recovery keys (XXXX-XXXX). It will be burned after use.";
				toggle.textContent = "Use 6-digit authenticator code instead";
				recInput.focus();
			} else {
				recInput.className = "otp-input hidden";
				input.className = "otp-input";
				desc.textContent = "Enter the 6-digit code from your authenticator app to unlock the admin dashboard.";
				toggle.textContent = "Lost your phone? Use a recovery key";
				input.focus();
			}
		});
	}
	async function submit() {
		if (busy) return;
		var payload;
		if (useRecovery) {
			var rk = recInput.value.toUpperCase().replace(/[^A-Z0-9-]/g, "");
			if (rk.replace(/-/g, "").length !== 8) { showErr("Enter an 8-character recovery key (XXXX-XXXX)."); recInput.focus(); return; }
			payload = { recoveryCode: rk };
		} else {
			var code = input.value.replace(/\\D+/g, "").slice(0, 6);
			if (code.length !== 6) { showErr("Enter all 6 digits."); input.focus(); return; }
			payload = { code: code };
		}
		busy = true; btn.disabled = true; showErr("");
		try {
			var res = await fetch("/api/admin/2fa/verify", {
				method: "POST",
				credentials: "same-origin",
				cache: "no-store",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(payload),
			});
			var body = await res.json().catch(function () { return {}; });
			if (!res.ok) {
				showErr(body.error || ("Verification failed (" + res.status + ")"));
				(useRecovery ? recInput : input).select();
				return;
			}
			location.reload();
		} catch (e) {
			showErr(e.message || "Network error");
		} finally {
			busy = false; btn.disabled = false;
		}
	}
	btn.addEventListener("click", submit);
	input.addEventListener("input", function () {
		var clean = input.value.replace(/\\D+/g, "").slice(0, 6);
		if (input.value !== clean) input.value = clean;
		if (clean.length === 6) submit();
	});
	input.addEventListener("keydown", function (ev) { if (ev.key === "Enter") submit(); });
	recInput.addEventListener("keydown", function (ev) { if (ev.key === "Enter") submit(); });
})();
</script>
</body></html>`;
}

function dashboardHtml(adminEmail: string, nonce: string, twoFaEnabled: boolean, twoFaSource: "env" | "db" | "none"): string {
	const twoFaBadge = twoFaEnabled
		? `<span class="badge badge-ok" title="Protected by Google OAuth + TOTP 2FA">2FA active</span>`
		: `<span class="badge badge-warn" title="Enable 2FA with an authenticator QR code">2FA off</span>`;
	const twoFaNotice = twoFaEnabled
		? ""
		: `<div class="banner" role="status" style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px"><span><strong>2FA is off.</strong> Scan a QR code with Google Authenticator, Bitwarden, or 1Password to protect /admin and unlock Clear logs.</span><button id="btn-setup-2fa-banner" type="button" class="btn btn-primary">Set up 2FA</button></div>`;
	const setupBtn = !twoFaEnabled
		? `<button id="btn-setup-2fa" type="button" class="btn btn-primary">Set up 2FA</button>`
		: `<button id="btn-security" type="button" class="btn">Security</button>`;
	const lockBtn = twoFaEnabled
		? `<button id="btn-lock" type="button" class="btn">Lock 2FA</button>`
		: "";
	const clearLogsBtn = twoFaEnabled
		? `<button id="btn-clear-logs" type="button" class="btn btn-danger">Clear logs</button>`
		: "";
	const securityBody = twoFaSource === "env"
		? `<p class="muted" style="margin:8px 0 14px;font-size:12.5px">2FA is managed via Cloudflare Worker secret (<code>ADMIN_TOTP_SECRET</code>). Update or remove it in your Cloudflare Worker settings.</p>`
		: `<p class="muted" style="margin:8px 0 10px;font-size:12.5px">2FA secret is stored encrypted (AES-256-GCM) in D1. Recovery keys remaining: <strong id="sec-rec-count">-</strong>.</p>
		<div class="row" style="margin-bottom:14px">
			<button id="btn-rotate-2fa" type="button" class="btn btn-primary">Rotate QR code</button>
		</div>
		<div style="border-top:1px solid var(--line);padding-top:12px">
			<div class="faint" style="margin-bottom:6px">Enter a current 6-digit code to regenerate recovery keys or disable 2FA:</div>
			<div id="sec-err" class="banner banner-err hidden" role="alert"></div>
			<div class="row">
				<input id="sec-code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000" style="width:120px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.18em;text-align:center">
				<button id="btn-regen-recovery" type="button" class="btn">New recovery keys</button>
				<button id="btn-disable-2fa" type="button" class="btn btn-danger">Disable 2FA</button>
			</div>
		</div>`;
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>unkernel Admin</title><style>${BASE_CSS}</style></head>
<body><div class="wrap">
<header>
	<div class="brand">
		<span class="logo">uk</span>
		<h1>unkernel Admin</h1>
		<span class="badge badge-ro">Admin · D1</span>
		${twoFaBadge}
	</div>
	<div class="row">
		<span class="faint mono">${esc(adminEmail)}</span>
		<button id="btn-auto" type="button" class="btn btn-active" title="Automatically refresh every 30 seconds">Auto 30s</button>
		<button id="btn-refresh" type="button" class="btn">Refresh</button>
		${setupBtn}
		${lockBtn}
		<a class="btn" href="/">Back to unkernel</a>
	</div>
</header>

${twoFaNotice}
<div id="banner" class="banner hidden" role="status"></div>

<section class="kpis" aria-label="Access summary">
	<div class="kpi">
		<div class="kpi-top"><span class="kpi-label">Live now</span><span id="live-dot" class="dot"></span></div>
		<div class="kpi-val" id="k-live">-</div>
		<div class="kpi-sub" id="k-live-sub">Active in last 5 min</div>
	</div>
	<div class="kpi">
		<div class="kpi-label">Total users</div>
		<div class="kpi-val" id="k-users">-</div>
		<div class="kpi-sub" id="k-users-sub">Google OAuth accounts</div>
	</div>
	<div class="kpi">
		<div class="kpi-label">Active (24h)</div>
		<div class="kpi-val" id="k-24h">-</div>
		<div class="kpi-sub" id="k-active-sub">7d: - · 30d: -</div>
	</div>
	<div class="kpi">
		<div class="kpi-label">Sign-ins (24h)</div>
		<div class="kpi-val" id="k-si24">-</div>
		<div class="kpi-sub" id="k-ev-sub">- sign-outs · - refreshes</div>
	</div>
	<div class="kpi">
		<div class="kpi-label">Status</div>
		<div class="kpi-val" id="k-db" style="font-size:18px;padding-top:4px">-</div>
		<div class="kpi-sub" id="k-updated">Not loaded yet</div>
	</div>
</section>

<section class="grid2" aria-label="Activity and geography">
	<div class="card">
		<div class="row" style="justify-content:space-between;margin-bottom:4px">
			<h2>Last 24 hours activity</h2>
			<div class="legend">
				<span><i style="background:var(--bar-si)"></i>Sign-ins</span>
				<span><i style="background:var(--bar-so)"></i>Sign-outs</span>
				<span><i style="background:var(--bar-rf)"></i>Refreshes</span>
			</div>
		</div>
		<div id="hourly-chart" class="chart-wrap" aria-label="Hourly access chart"></div>
		<div class="chart-axis"><span id="ax-start">24h ago</span><span>12h ago</span><span>Now</span></div>
	</div>
	<div class="card">
		<div class="row" style="justify-content:space-between">
			<h2>Countries</h2>
			<span class="faint">by user</span>
		</div>
		<div id="ctry-list" class="ctry-list"><span class="faint">Loading…</span></div>
	</div>
</section>

<section class="section">
	<div class="toolbar">
		<div class="row">
			<h2>Users</h2>
			<span id="users-online-chip" class="badge hidden"></span>
		</div>
		<div class="row">
			<input id="user-q" type="search" placeholder="Search email or name…" aria-label="Search users">
			<select id="user-sort" aria-label="Sort users">
				<option value="last_seen">Last seen</option>
				<option value="first_seen">First seen</option>
				<option value="sign_ins">Most sign-ins</option>
				<option value="email">Email (A–Z)</option>
			</select>
		</div>
	</div>
	<div class="tbl-wrap">
		<table>
			<thead><tr>
				<th>User</th><th>Device</th><th>Country</th><th class="num">Sign-ins</th>
				<th class="num">Refreshes</th><th>Last event</th><th>Last seen</th>
			</tr></thead>
			<tbody id="users-body"><tr><td colspan="7" class="muted">Loading…</td></tr></tbody>
		</table>
	</div>
	<div class="pager">
		<span id="users-info">-</span>
		<div class="row">
			<button id="users-prev" type="button" class="btn">Prev</button>
			<button id="users-next" type="button" class="btn">Next</button>
		</div>
	</div>
</section>

<section class="section">
	<div class="toolbar">
		<div class="row">
			<h2>Access events</h2>
			<span id="user-filter-chip" class="chip hidden">
				<span id="user-filter-label"></span>
				<button id="clear-user-filter" type="button" class="btn" style="padding:1px 6px;font-size:11px">Clear</button>
			</span>
		</div>
		<div class="row">
			<div class="pills" role="group" aria-label="Filter event type">
				<button type="button" class="pill on" data-ev="">All</button>
				<button type="button" class="pill" data-ev="sign_in">Sign in</button>
				<button type="button" class="pill" data-ev="sign_out">Sign out</button>
				<button type="button" class="pill" data-ev="token_refresh">Refresh</button>
			</div>
			${clearLogsBtn}
		</div>
	</div>
	<div class="tbl-wrap">
		<table>
			<thead><tr>
				<th>Time</th><th>Event</th><th>User</th><th>Device</th><th>Country</th><th>IP hash</th>
			</tr></thead>
			<tbody id="events-body"><tr><td colspan="6" class="muted">Loading…</td></tr></tbody>
		</table>
	</div>
	<div class="pager">
		<span id="events-info">-</span>
		<div class="row">
			<button id="events-prev" type="button" class="btn">Prev</button>
			<button id="events-next" type="button" class="btn">Next</button>
		</div>
	</div>
</section>

<details class="db-info">
	<summary>What is stored in Cloudflare D1 (unkernel-access)?</summary>
	<div class="tbl-wrap">
		<table>
			<thead><tr><th>Table</th><th>Columns stored</th><th>Purpose &amp; retention</th></tr></thead>
			<tbody>
				<tr>
					<td class="mono">users</td>
					<td>Google sub (PK), email, name, picture URL, first/last seen, sign-in &amp; refresh counts, last event, country, HMAC IP hash, truncated UA</td>
					<td>One summary row per signed-in Google account.</td>
				</tr>
				<tr>
					<td class="mono">access_events</td>
					<td>id, user_sub, event (sign_in / token_refresh / sign_out), timestamp, country, HMAC IP hash, truncated UA</td>
					<td>Append-only auth audit log (~150 B/row). Powers the 24h chart and event log.</td>
				</tr>
				<tr>
					<td class="mono">presence</td>
					<td>Random per-tab session_id (PK), optional user_sub (from verified cookie), country, last_seen_at</td>
					<td>Live user counter (5-min active window). Rows older than 1 hour are pruned automatically; tab close removes immediately.</td>
				</tr>
				<tr>
					<td class="mono">admin_2fa_guard</td>
					<td>Admin sub (PK), fails, locked_until, last TOTP step, totp_enabled, AES-256-GCM sealed TOTP secret</td>
					<td>Stores encrypted self-serve 2FA secret, 15-min lockout after 5 bad codes, and replay protection.</td>
				</tr>
			</tbody>
		</table>
	</div>
	<p class="faint" style="margin:8px 0 0"><strong>Never stored in D1:</strong> raw IP addresses, passwords, plaintext TOTP secrets, Google access/refresh tokens, Drive backup files, or anything inside a user&apos;s Linux VM.</p>
</details>

<div id="qr-modal" class="modal-bg hidden" role="dialog" aria-modal="true" aria-labelledby="qr-modal-title">
	<div class="modal">
		<h2 id="qr-modal-title" style="font-size:15px">Set up Authenticator 2FA</h2>
		<p class="muted" style="margin:6px 0 0;font-size:12.5px">Scan this QR code with Google Authenticator, Bitwarden, Authy, or 1Password. It is generated privately on your server.</p>
		<div style="text-align:center">
			<div id="qr-box" class="qr-box"><span class="faint">Generating QR…</span></div>
		</div>
		<div class="faint">Or enter this setup key manually (Time-based, 6 digits, 30s):</div>
		<div class="secret-row">
			<code id="qr-secret">-</code>
			<button id="qr-copy" type="button" class="btn">Copy</button>
		</div>
		<div id="qr-err" class="banner banner-err hidden" role="alert"></div>
		<input id="qr-code" class="otp-input" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000" aria-label="6-digit verification code">
		<div class="row" style="justify-content:space-between;margin-top:14px">
			<button id="qr-cancel" type="button" class="btn">Cancel</button>
			<button id="qr-enable" type="button" class="btn btn-primary">Verify &amp; Enable 2FA</button>
		</div>
	</div>
</div>

<div id="rec-modal" class="modal-bg hidden" role="dialog" aria-modal="true" aria-labelledby="rec-modal-title">
	<div class="modal">
		<h2 id="rec-modal-title" style="font-size:15px">Save your one-time recovery keys</h2>
		<p class="muted" style="margin:6px 0 0;font-size:12.5px">Each key works <strong>once</strong> if you lose your authenticator phone. They are hashed with HMAC-SHA256 and will <strong>never be shown again</strong>.</p>
		<div id="rec-grid" class="rec-grid"></div>
		<div class="row" style="justify-content:space-between;margin-top:14px">
			<div class="row">
				<button id="rec-copy" type="button" class="btn">Copy all</button>
				<button id="rec-download" type="button" class="btn">Download .txt</button>
			</div>
			<button id="rec-done" type="button" class="btn btn-primary">I saved these keys</button>
		</div>
	</div>
</div>

<div id="sec-modal" class="modal-bg hidden" role="dialog" aria-modal="true" aria-labelledby="sec-modal-title">
	<div class="modal">
		<h2 id="sec-modal-title" style="font-size:15px">2FA Security Settings</h2>
		${securityBody}
		<div class="row" style="justify-content:flex-end;margin-top:14px">
			<button id="sec-close" type="button" class="btn">Close</button>
		</div>
	</div>
</div>

<div id="clear-modal" class="modal-bg hidden" role="dialog" aria-modal="true" aria-labelledby="clear-modal-title">
	<div class="modal">
		<h2 id="clear-modal-title" style="font-size:15px">Clear all access event logs?</h2>
		<p class="muted" style="margin:8px 0 14px;font-size:12.5px">
			This permanently deletes all rows from <code>access_events</code> (<span id="clear-count">0</span> matching logs shown).
			User summary rows in <code>users</code> are kept. This cannot be undone.
		</p>
		<div class="row" style="justify-content:flex-end">
			<button id="clear-cancel" type="button" class="btn">Cancel</button>
			<button id="clear-confirm" type="button" class="btn btn-danger">Delete all event logs</button>
		</div>
	</div>
</div>

<footer>
	GET /api/admin/{overview,users,events} are strictly SELECT-only. Click any user row to filter their events. Client IPs are HMAC-SHA256 hashed.
</footer>
</div>

<script nonce="${nonce}">
(function () {
	var state = {
		userQ: "",
		userSort: "last_seen",
		userOffset: 0,
		userLimit: 25,
		eventType: "",
		eventSub: "",
		eventSubLabel: "",
		eventOffset: 0,
		eventLimit: 30,
		autoRefresh: true,
	};

	function el(tag, attrs, text) {
		var node = document.createElement(tag);
		if (attrs) {
			Object.keys(attrs).forEach(function (k) { node.setAttribute(k, attrs[k]); });
		}
		if (text !== undefined && text !== null) node.textContent = String(text);
		return node;
	}

	function clear(node) {
		while (node.firstChild) node.removeChild(node.firstChild);
	}

	function fmtTime(ms) {
		if (!ms) return "-";
		try { return new Date(ms).toLocaleString(); } catch (e) { return String(ms); }
	}

	function fmtRel(ms, nowMs) {
		if (!ms) return "-";
		var diff = Math.max(0, Math.floor((nowMs - ms) / 1000));
		if (diff < 60) return "Just now";
		if (diff < 3600) return Math.floor(diff / 60) + "m ago";
		if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
		return Math.floor(diff / 86400) + "d ago";
	}

	function parseDevice(ua) {
		if (!ua) return "-";
		var b = "Browser";
		var m;
		if ((m = ua.match(/Edg\\/(\\d+)/))) b = "Edge " + m[1];
		else if ((m = ua.match(/OPR\\/(\\d+)/))) b = "Opera " + m[1];
		else if ((m = ua.match(/Chrome\\/(\\d+)/))) b = "Chrome " + m[1];
		else if ((m = ua.match(/Firefox\\/(\\d+)/))) b = "Firefox " + m[1];
		else if ((m = ua.match(/Version\\/(\\d+).*Safari/))) b = "Safari " + m[1];
		var os = "Unknown OS";
		if (/Windows NT/.test(ua)) os = "Windows";
		else if (/Android/.test(ua)) os = "Android";
		else if (/iPhone|iPad/.test(ua)) os = "iOS";
		else if (/Mac OS X/.test(ua)) os = "macOS";
		else if (/CrOS/.test(ua)) os = "ChromeOS";
		else if (/Linux/.test(ua)) os = "Linux";
		return b + " · " + os;
	}

	function avatarHue(str) {
		var h = 0;
		for (var i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) % 360;
		return h;
	}

	function initials(name, email) {
		var src = (name || email || "?").trim();
		var parts = src.split(/\\s+/).filter(Boolean);
		if (parts.length >= 2) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
		return src.slice(0, 2).toUpperCase();
	}

	function eventBadge(ev) {
		var cls = "badge";
		var label = ev;
		if (ev === "sign_in") { cls += " badge-si"; label = "Sign in"; }
		else if (ev === "sign_out") { cls += " badge-so"; label = "Sign out"; }
		else if (ev === "token_refresh") { cls += " badge-rf"; label = "Refresh"; }
		return el("span", { class: cls }, label);
	}

	function setBanner(msg, isErr) {
		var b = document.getElementById("banner");
		if (!msg) { b.className = "banner hidden"; b.textContent = ""; return; }
		b.className = isErr ? "banner banner-err" : "banner";
		b.textContent = msg;
	}

	async function getJson(path) {
		var res = await fetch(path, { credentials: "same-origin", cache: "no-store" });
		var body = await res.json().catch(function () { return {}; });
		if (res.status === 403 && body.code === "2fa_required") {
			location.reload();
			throw new Error("2FA verification required");
		}
		if (!res.ok) throw new Error(body.error || ("Request failed (" + res.status + ")"));
		return body;
	}

	function emptyRow(tbody, cols, msg) {
		clear(tbody);
		var tr = el("tr");
		tr.appendChild(el("td", { colspan: String(cols), class: "muted" }, msg));
		tbody.appendChild(tr);
	}

	function renderHourly(buckets) {
		var wrap = document.getElementById("hourly-chart");
		var axStart = document.getElementById("ax-start");
		clear(wrap);
		if (!buckets || !buckets.length) {
			axStart.textContent = "-";
			return;
		}
		var maxTotal = 1;
		buckets.forEach(function (b) {
			var tot = (b.signIns || 0) + (b.signOuts || 0) + (b.refreshes || 0);
			if (tot > maxTotal) maxTotal = tot;
		});
		var first = new Date(buckets[0].hourMs);
		axStart.textContent = "24h ago (" + first.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) + ")";
		buckets.forEach(function (b) {
			var d = new Date(b.hourMs);
			var label = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
			var tip = label + " — " + b.signIns + " sign-in, " + b.signOuts + " sign-out, " + b.refreshes + " refresh";
			var col = el("div", { class: "bar-col", title: tip });
			var segs = [
				{ cls: "bar-seg bar-rf", n: b.refreshes || 0 },
				{ cls: "bar-seg bar-so", n: b.signOuts || 0 },
				{ cls: "bar-seg bar-si", n: b.signIns || 0 },
			];
			segs.forEach(function (s) {
				if (s.n <= 0) return;
				var pct = Math.max(4, Math.round((s.n / maxTotal) * 100));
				col.appendChild(el("div", { class: s.cls, style: "height:" + pct + "%" }));
			});
			wrap.appendChild(col);
		});
	}

	function renderCountries(list, totalUsers) {
		var wrap = document.getElementById("ctry-list");
		clear(wrap);
		if (!list || !list.length) {
			wrap.appendChild(el("span", { class: "faint" }, "No users yet."));
			return;
		}
		var denom = Math.max(1, totalUsers || list[0].count || 1);
		list.forEach(function (c) {
			var row = el("div", { class: "ctry-row" });
			row.appendChild(el("span", { class: "mono" }, c.country));
			var track = el("div", { class: "ctry-track" });
			var pct = Math.max(6, Math.round((c.count / denom) * 100));
			track.appendChild(el("div", { class: "ctry-fill", style: "width:" + pct + "%" }));
			row.appendChild(track);
			row.appendChild(el("span", { class: "num faint" }, c.count + " (" + Math.round((c.count / denom) * 100) + "%)"));
			wrap.appendChild(row);
		});
	}

	async function loadOverview() {
		var ov = await getJson("/api/admin/overview");
		var t = ov.totals || {};
		var live = ov.live || { total: 0, signedIn: 0, guests: 0, tabs: 0 };
		document.getElementById("k-live").textContent = String(live.total ?? 0);
		document.getElementById("live-dot").className = live.total > 0 ? "dot dot-live" : "dot";
		var tabNote = live.tabs > live.total ? " (" + live.tabs + " tabs)" : "";
		document.getElementById("k-live-sub").textContent = (live.signedIn ?? 0) + " signed in · " + (live.guests ?? 0) + " guest" + tabNote;
		var chip = document.getElementById("users-online-chip");
		if ((live.signedIn ?? 0) > 0) {
			chip.className = "badge badge-ok";
			chip.textContent = live.signedIn + " online";
		} else {
			chip.className = "badge hidden";
		}

		document.getElementById("k-users").textContent = String(t.users ?? 0);
		var topC = ov.countries && ov.countries.length ? ov.countries[0] : null;
		document.getElementById("k-users-sub").textContent = topC ? ("Top: " + topC.country + " (" + topC.count + ")") : "Google OAuth accounts";
		document.getElementById("k-24h").textContent = String(t.active24h ?? 0);
		document.getElementById("k-active-sub").textContent = "7d: " + (t.active7d ?? 0) + " · 30d: " + (t.active30d ?? 0);
		document.getElementById("k-si24").textContent = String(t.signIns24h ?? 0);
		document.getElementById("k-ev-sub").textContent = (t.signOuts24h ?? 0) + " sign-outs · " + (t.refreshes24h ?? 0) + " refreshes";

		var dbEl = document.getElementById("k-db");
		if (ov.twoFactor && typeof ov.twoFactor.recoveryRemaining === "number") {
			var rEl = document.getElementById("sec-rec-count");
			if (rEl) rEl.textContent = ov.twoFactor.recoveryRemaining + " of 8";
		}
		if (ov.dbBound) {
			dbEl.textContent = "Healthy";
			dbEl.style.color = "var(--ok)";
		} else {
			dbEl.textContent = "D1 unbound";
			dbEl.style.color = "var(--warn)";
		}
		document.getElementById("k-updated").textContent = "Updated " + new Date(ov.now || Date.now()).toLocaleTimeString();

		renderHourly(ov.hourly || []);
		renderCountries(ov.countries || [], t.users || 0);

		if (!ov.dbBound) {
			setBanner("D1 database binding (DB) is not attached yet. Apply web/migrations/0001_access_log.sql and 0002_presence_and_2fa.sql.", false);
			emptyRow(document.getElementById("users-body"), 7, "D1 not bound.");
			emptyRow(document.getElementById("events-body"), 6, "D1 not bound.");
			return false;
		}
		setBanner("", false);
		return ov.now || Date.now();
	}

	async function loadUsers(nowMs) {
		var qs = new URLSearchParams({
			q: state.userQ,
			sort: state.userSort,
			limit: String(state.userLimit),
			offset: String(state.userOffset),
		});
		var data = await getJson("/api/admin/users?" + qs.toString());
		var tbody = document.getElementById("users-body");
		clear(tbody);
		if (!data.users || !data.users.length) {
			emptyRow(tbody, 7, "No matching users yet.");
		} else {
			data.users.forEach(function (u) {
				var tr = el("tr", { class: "clickable", title: "Click to filter access events for this user" });
				var userTd = el("td");
				var wrap = el("div", { class: "user-cell" });
				var av = el("span", { class: "avatar", style: "background:hsl(" + avatarHue(u.email) + ",52%,42%)" }, initials(u.name, u.email));
				wrap.appendChild(av);
				var meta = el("div");
				var nameLine = el("div", { class: "row", style: "gap:6px" });
				nameLine.appendChild(el("span", { style: "font-weight:500" }, u.name || u.email));
				if (u.online) {
					var onBadge = el("span", { class: "badge badge-ok", style: "padding:1px 6px;font-size:10px" });
					onBadge.appendChild(el("span", { class: "dot dot-live", style: "width:5px;height:5px" }));
					onBadge.appendChild(document.createTextNode("Live"));
					nameLine.appendChild(onBadge);
				}
				meta.appendChild(nameLine);
				meta.appendChild(el("div", { class: "faint mono" }, u.email));
				wrap.appendChild(meta);
				userTd.appendChild(wrap);
				tr.appendChild(userTd);

				tr.appendChild(el("td", { title: u.lastUserAgent || "" }, parseDevice(u.lastUserAgent)));
				tr.appendChild(el("td", { class: "mono" }, u.lastCountry || "-"));
				tr.appendChild(el("td", { class: "num" }, u.signInCount));
				tr.appendChild(el("td", { class: "num" }, u.refreshCount));
				var evTd = el("td");
				evTd.appendChild(eventBadge(u.lastEvent));
				tr.appendChild(evTd);

				var seenTd = el("td", { title: "First seen: " + fmtTime(u.firstSeenAt) + "\\nLast seen: " + fmtTime(u.lastSeenAt) });
				seenTd.appendChild(el("div", null, fmtRel(u.lastSeenAt, nowMs)));
				seenTd.appendChild(el("div", { class: "faint" }, fmtTime(u.lastSeenAt)));
				tr.appendChild(seenTd);

				tr.addEventListener("click", function () {
					state.eventSub = u.sub;
					state.eventSubLabel = u.email;
					state.eventOffset = 0;
					syncFilterChip();
					loadEvents(nowMs).catch(function (e) { setBanner(e.message, true); });
				});
				tbody.appendChild(tr);
			});
		}
		var start = data.total === 0 ? 0 : data.offset + 1;
		var end = Math.min(data.total, data.offset + (data.users ? data.users.length : 0));
		document.getElementById("users-info").textContent = start + "–" + end + " of " + data.total;
		document.getElementById("users-prev").disabled = data.offset <= 0;
		document.getElementById("users-next").disabled = data.offset + data.limit >= data.total;
	}

	function syncFilterChip() {
		var chip = document.getElementById("user-filter-chip");
		if (state.eventSub) {
			chip.className = "chip";
			document.getElementById("user-filter-label").textContent = "User: " + (state.eventSubLabel || state.eventSub);
		} else {
			chip.className = "chip hidden";
		}
	}

	async function loadEvents(nowMs) {
		var qs = new URLSearchParams({
			limit: String(state.eventLimit),
			offset: String(state.eventOffset),
		});
		if (state.eventType) qs.set("event", state.eventType);
		if (state.eventSub) qs.set("sub", state.eventSub);
		var data = await getJson("/api/admin/events?" + qs.toString());
		var tbody = document.getElementById("events-body");
		clear(tbody);
		if (!data.events || !data.events.length) {
			emptyRow(tbody, 6, "No matching access events yet.");
		} else {
			data.events.forEach(function (ev) {
				var tr = el("tr");
				var timeTd = el("td", { title: fmtTime(ev.at) });
				timeTd.appendChild(el("div", null, fmtRel(ev.at, nowMs)));
				timeTd.appendChild(el("div", { class: "faint" }, fmtTime(ev.at)));
				tr.appendChild(timeTd);

				var evTd = el("td");
				evTd.appendChild(eventBadge(ev.event));
				tr.appendChild(evTd);

				var userTd = el("td");
				userTd.appendChild(el("div", null, ev.name || ev.email || ev.userSub));
				if (ev.email) userTd.appendChild(el("div", { class: "faint mono" }, ev.email));
				tr.appendChild(userTd);

				tr.appendChild(el("td", { title: ev.userAgent || "" }, parseDevice(ev.userAgent)));
				tr.appendChild(el("td", { class: "mono" }, ev.country || "-"));
				tr.appendChild(el("td", { class: "mono faint" }, ev.ipHash || "-"));
				tbody.appendChild(tr);
			});
		}
		var start = data.total === 0 ? 0 : data.offset + 1;
		var end = Math.min(data.total, data.offset + (data.events ? data.events.length : 0));
		document.getElementById("events-info").textContent = start + "–" + end + " of " + data.total;
		document.getElementById("clear-count").textContent = String(data.total);
		document.getElementById("events-prev").disabled = data.offset <= 0;
		document.getElementById("events-next").disabled = data.offset + data.limit >= data.total;
	}

	async function reloadAll() {
		try {
			var nowMs = await loadOverview();
			if (nowMs) await Promise.all([loadUsers(nowMs), loadEvents(nowMs)]);
		} catch (e) {
			setBanner(e.message || String(e), true);
		}
	}

	var searchTimer = null;
	document.getElementById("user-q").addEventListener("input", function (ev) {
		state.userQ = ev.target.value;
		state.userOffset = 0;
		clearTimeout(searchTimer);
		searchTimer = setTimeout(function () {
			loadUsers(Date.now()).catch(function (e) { setBanner(e.message, true); });
		}, 250);
	});
	document.getElementById("user-sort").addEventListener("change", function (ev) {
		state.userSort = ev.target.value;
		state.userOffset = 0;
		loadUsers(Date.now()).catch(function (e) { setBanner(e.message, true); });
	});
	document.querySelectorAll(".pill[data-ev]").forEach(function (btn) {
		btn.addEventListener("click", function () {
			document.querySelectorAll(".pill[data-ev]").forEach(function (b) { b.className = "pill"; });
			btn.className = "pill on";
			state.eventType = btn.getAttribute("data-ev") || "";
			state.eventOffset = 0;
			loadEvents(Date.now()).catch(function (e) { setBanner(e.message, true); });
		});
	});
	document.getElementById("clear-user-filter").addEventListener("click", function () {
		state.eventSub = "";
		state.eventSubLabel = "";
		state.eventOffset = 0;
		syncFilterChip();
		loadEvents(Date.now()).catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("users-prev").addEventListener("click", function () {
		state.userOffset = Math.max(0, state.userOffset - state.userLimit);
		loadUsers(Date.now()).catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("users-next").addEventListener("click", function () {
		state.userOffset += state.userLimit;
		loadUsers(Date.now()).catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("events-prev").addEventListener("click", function () {
		state.eventOffset = Math.max(0, state.eventOffset - state.eventLimit);
		loadEvents(Date.now()).catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("events-next").addEventListener("click", function () {
		state.eventOffset += state.eventLimit;
		loadEvents(Date.now()).catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("btn-refresh").addEventListener("click", reloadAll);

	var autoBtn = document.getElementById("btn-auto");
	autoBtn.addEventListener("click", function () {
		state.autoRefresh = !state.autoRefresh;
		autoBtn.textContent = state.autoRefresh ? "Auto 30s" : "Paused";
		autoBtn.className = state.autoRefresh ? "btn btn-active" : "btn";
	});
	setInterval(function () {
		if (state.autoRefresh && document.visibilityState === "visible") reloadAll();
	}, 30000);

	var lockBtn = document.getElementById("btn-lock");
	if (lockBtn) {
		lockBtn.addEventListener("click", async function () {
			await fetch("/api/admin/2fa/lock", { method: "POST", credentials: "same-origin", cache: "no-store" }).catch(function () {});
			location.reload();
		});
	}

	var qrModal = document.getElementById("qr-modal");
	var qrBox = document.getElementById("qr-box");
	var qrSecret = document.getElementById("qr-secret");
	var qrErr = document.getElementById("qr-err");
	var qrCode = document.getElementById("qr-code");
	var qrEnable = document.getElementById("qr-enable");
	var qrCopy = document.getElementById("qr-copy");
	var qrCancel = document.getElementById("qr-cancel");
	var currentRawSecret = "";
	var enableBusy = false;

	function setQrErr(msg) {
		if (!msg) { qrErr.className = "banner banner-err hidden"; qrErr.textContent = ""; return; }
		qrErr.className = "banner banner-err";
		qrErr.textContent = msg;
	}

	function renderQrSvgDom(qr) {
		clear(qrBox);
		var NS = "http://www.w3.org/2000/svg";
		var svg = document.createElementNS(NS, "svg");
		svg.setAttribute("viewBox", "0 0 " + qr.viewSize + " " + qr.viewSize);
		svg.setAttribute("shape-rendering", "crispEdges");
		svg.setAttribute("role", "img");
		svg.setAttribute("aria-label", "Authenticator 2FA QR code");
		var bg = document.createElementNS(NS, "rect");
		bg.setAttribute("width", String(qr.viewSize));
		bg.setAttribute("height", String(qr.viewSize));
		bg.setAttribute("fill", "#ffffff");
		svg.appendChild(bg);
		var p = document.createElementNS(NS, "path");
		p.setAttribute("d", qr.path);
		p.setAttribute("fill", "#000000");
		svg.appendChild(p);
		qrBox.appendChild(svg);
	}

	async function openQrSetup() {
		setQrErr("");
		qrCode.value = "";
		qrSecret.textContent = "Generating…";
		clear(qrBox);
		qrBox.appendChild(el("span", { class: "faint" }, "Generating QR…"));
		qrModal.className = "modal-bg";
		try {
			var res = await fetch("/api/admin/2fa/setup", { method: "POST", credentials: "same-origin", cache: "no-store" });
			var body = await res.json().catch(function () { return {}; });
			if (res.status === 403 && body.code === "2fa_required") { location.reload(); return; }
			if (!res.ok) throw new Error(body.error || ("Setup failed (" + res.status + ")"));
			currentRawSecret = body.secret || "";
			qrSecret.textContent = currentRawSecret.replace(/(.{4})/g, "$1 ").trim();
			renderQrSvgDom(body.qr);
			qrCode.focus();
		} catch (e) {
			setQrErr(e.message || String(e));
		}
	}

	var recModal = document.getElementById("rec-modal");
	var recGrid = document.getElementById("rec-grid");
	var recCopy = document.getElementById("rec-copy");
	var recDownload = document.getElementById("rec-download");
	var recDone = document.getElementById("rec-done");
	var shownRecoveryCodes = [];

	function showRecoveryModal(codes) {
		shownRecoveryCodes = codes || [];
		clear(recGrid);
		shownRecoveryCodes.forEach(function (c) {
			recGrid.appendChild(el("div", { class: "rec-code" }, c));
		});
		if (qrModal) qrModal.className = "modal-bg hidden";
		if (secModal) secModal.className = "modal-bg hidden";
		recModal.className = "modal-bg";
	}
	if (recCopy) {
		recCopy.addEventListener("click", function () {
			if (!shownRecoveryCodes.length || !navigator.clipboard) return;
			navigator.clipboard.writeText(shownRecoveryCodes.join("\\n")).then(function () {
				recCopy.textContent = "Copied";
				setTimeout(function () { recCopy.textContent = "Copy all"; }, 1500);
			}, function () {});
		});
	}
	if (recDownload) {
		recDownload.addEventListener("click", function () {
			if (!shownRecoveryCodes.length) return;
			var text = "unkernel Admin 2FA Recovery Keys\\nEach key works once. Store safely.\\n\\n" + shownRecoveryCodes.join("\\n") + "\\n";
			var blob = new Blob([text], { type: "text/plain" });
			var a = document.createElement("a");
			a.href = URL.createObjectURL(blob);
			a.download = "unkernel-admin-recovery-keys.txt";
			a.click();
			setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
		});
	}
	if (recDone) recDone.addEventListener("click", function () { location.reload(); });

	async function submitEnable2fa() {
		if (enableBusy) return;
		var code = qrCode.value.replace(/\\D+/g, "").slice(0, 6);
		if (code.length !== 6) { setQrErr("Enter all 6 digits from your authenticator app."); qrCode.focus(); return; }
		enableBusy = true; qrEnable.disabled = true; setQrErr("");
		try {
			var res = await fetch("/api/admin/2fa/enable", {
				method: "POST",
				credentials: "same-origin",
				cache: "no-store",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ code: code }),
			});
			var body = await res.json().catch(function () { return {}; });
			if (!res.ok) { setQrErr(body.error || ("Enable failed (" + res.status + ")")); qrCode.select(); return; }
			if (body.recoveryCodes && body.recoveryCodes.length) showRecoveryModal(body.recoveryCodes);
			else location.reload();
		} catch (e) {
			setQrErr(e.message || String(e));
		} finally {
			enableBusy = false; qrEnable.disabled = false;
		}
	}

	var setupBtn = document.getElementById("btn-setup-2fa");
	var setupBannerBtn = document.getElementById("btn-setup-2fa-banner");
	if (setupBtn) setupBtn.addEventListener("click", openQrSetup);
	if (setupBannerBtn) setupBannerBtn.addEventListener("click", openQrSetup);
	if (qrCancel) qrCancel.addEventListener("click", function () { qrModal.className = "modal-bg hidden"; });
	if (qrModal) qrModal.addEventListener("click", function (ev) { if (ev.target === qrModal) qrModal.className = "modal-bg hidden"; });
	if (qrEnable) qrEnable.addEventListener("click", submitEnable2fa);
	if (qrCode) {
		qrCode.addEventListener("input", function () {
			var clean = qrCode.value.replace(/\\D+/g, "").slice(0, 6);
			if (qrCode.value !== clean) qrCode.value = clean;
			if (clean.length === 6) submitEnable2fa();
		});
		qrCode.addEventListener("keydown", function (ev) { if (ev.key === "Enter") submitEnable2fa(); });
	}
	if (qrCopy) {
		qrCopy.addEventListener("click", function () {
			if (!currentRawSecret || !navigator.clipboard) return;
			navigator.clipboard.writeText(currentRawSecret).then(function () {
				qrCopy.textContent = "Copied";
				setTimeout(function () { qrCopy.textContent = "Copy"; }, 1500);
			}, function () {});
		});
	}

	var secModal = document.getElementById("sec-modal");
	var secBtn = document.getElementById("btn-security");
	var secClose = document.getElementById("sec-close");
	var rotateBtn = document.getElementById("btn-rotate-2fa");
	var regenBtn = document.getElementById("btn-regen-recovery");
	var disableBtn = document.getElementById("btn-disable-2fa");
	var secCode = document.getElementById("sec-code");
	var secErr = document.getElementById("sec-err");
	if (secBtn && secModal) secBtn.addEventListener("click", function () { if (secErr) secErr.className = "banner banner-err hidden"; secModal.className = "modal-bg"; });
	if (secClose && secModal) secClose.addEventListener("click", function () { secModal.className = "modal-bg hidden"; });
	if (secModal) secModal.addEventListener("click", function (ev) { if (ev.target === secModal) secModal.className = "modal-bg hidden"; });
	if (rotateBtn && secModal) rotateBtn.addEventListener("click", function () { secModal.className = "modal-bg hidden"; openQrSetup(); });
	if (regenBtn && secCode && secErr) {
		regenBtn.addEventListener("click", async function () {
			var code = secCode.value.replace(/\\D+/g, "").slice(0, 6);
			if (code.length !== 6) { secErr.className = "banner banner-err"; secErr.textContent = "Enter a current 6-digit code."; secCode.focus(); return; }
			regenBtn.disabled = true;
			try {
				var res = await fetch("/api/admin/2fa/recovery/regenerate", {
					method: "POST",
					credentials: "same-origin",
					cache: "no-store",
					headers: { "content-type": "application/json" },
					body: JSON.stringify({ code: code }),
				});
				var body = await res.json().catch(function () { return {}; });
				if (!res.ok) { secErr.className = "banner banner-err"; secErr.textContent = body.error || ("Regenerate failed (" + res.status + ")"); return; }
				secCode.value = "";
				showRecoveryModal(body.recoveryCodes || []);
			} catch (e) {
				secErr.className = "banner banner-err"; secErr.textContent = e.message || String(e);
			} finally {
				regenBtn.disabled = false;
			}
		});
	}
	if (disableBtn && secCode && secErr) {
		disableBtn.addEventListener("click", async function () {
			var code = secCode.value.replace(/\\D+/g, "").slice(0, 6);
			if (code.length !== 6) { secErr.className = "banner banner-err"; secErr.textContent = "Enter a current 6-digit code."; secCode.focus(); return; }
			disableBtn.disabled = true;
			try {
				var res = await fetch("/api/admin/2fa/disable", {
					method: "POST",
					credentials: "same-origin",
					cache: "no-store",
					headers: { "content-type": "application/json" },
					body: JSON.stringify({ code: code }),
				});
				var body = await res.json().catch(function () { return {}; });
				if (!res.ok) { secErr.className = "banner banner-err"; secErr.textContent = body.error || ("Disable failed (" + res.status + ")"); return; }
				location.reload();
			} catch (e) {
				secErr.className = "banner banner-err"; secErr.textContent = e.message || String(e);
			} finally {
				disableBtn.disabled = false;
			}
		});
	}

	var clearModal = document.getElementById("clear-modal");
	var clearBtn = document.getElementById("btn-clear-logs");
	var clearCancel = document.getElementById("clear-cancel");
	var clearConfirm = document.getElementById("clear-confirm");
	if (clearBtn && clearModal && clearCancel && clearConfirm) {
		clearBtn.addEventListener("click", function () { clearModal.className = "modal-bg"; });
		clearCancel.addEventListener("click", function () { clearModal.className = "modal-bg hidden"; });
		clearModal.addEventListener("click", function (ev) { if (ev.target === clearModal) clearModal.className = "modal-bg hidden"; });
		clearConfirm.addEventListener("click", async function () {
			clearConfirm.disabled = true;
			try {
				var res = await fetch("/api/admin/events/clear", {
					method: "POST",
					credentials: "same-origin",
					cache: "no-store",
					headers: { "content-type": "application/json" },
					body: JSON.stringify({ confirm: "CLEAR" }),
				});
				var body = await res.json().catch(function () { return {}; });
				if (res.status === 403 && body.code === "2fa_required") { location.reload(); return; }
				if (!res.ok) throw new Error(body.error || ("Clear failed (" + res.status + ")"));
				clearModal.className = "modal-bg hidden";
				state.eventOffset = 0;
				await reloadAll();
				setBanner("Cleared " + (body.deleted ?? 0) + " access event log(s).", false);
			} catch (e) {
				clearModal.className = "modal-bg hidden";
				setBanner(e.message || String(e), true);
			} finally {
				clearConfirm.disabled = false;
			}
		});
	}

	reloadAll();
})();
</script>
</body></html>`;
}

/** Pure Request -> Response handler for the gated read-only /admin page. */
export async function handleAdminPage(
	req: Request,
	env: AuthEnv | null,
	adminEmails: Set<string>,
	now: number = Date.now(),
	envTotp: AdminTotpConfig = NO_TOTP,
	db: D1DatabaseLike | null = null,
): Promise<Response> {
	const nonce = makeNonce();
	if (req.method !== "GET" && req.method !== "HEAD") {
		return new Response("Method Not Allowed", { status: 405, headers: { allow: "GET, HEAD", "cache-control": "no-store" } });
	}
	if (!env) {
		return htmlResponse(
			gateHtml(
				"Not configured",
				"Authentication is not configured on this server.",
				`<a class="btn" href="/">Back to unkernel</a>`,
			),
			503,
			nonce,
		);
	}
	if (adminEmails.size === 0) {
		return htmlResponse(
			gateHtml(
				"Admin access disabled",
				"Admin access is not configured on this server.",
				`<a class="btn" href="/">Back to unkernel</a>`,
			),
			403,
			nonce,
		);
	}
	const cookies = parseCookies(req.headers.get("cookie"));
	const session = await unsealCookie<AuthSession>(cookies[AUTH_COOKIE], env.cookieSecret);
	if (!session?.refreshToken) {
		return htmlResponse(
			gateHtml(
				"Sign in required",
				"Sign in with an approved Google account to view the read-only access log.",
				`<a class="btn btn-primary" href="/api/auth/google/start?returnTo=%2Fadmin">Continue with Google</a><a class="btn" href="/">Back to unkernel</a>`,
			),
			401,
			nonce,
		);
	}
	if (!isAdminSession(session, adminEmails)) {
		emitObsLog("warn", "admin.page_denied", { route: "/admin", method: req.method, status: 403, country: reqCountry(req), reason: "not_admin" });
		return htmlResponse(
			gateHtml(
				"Access denied",
				"This Google account is not authorized to access /admin.",
				`<a class="btn" href="/">Back to unkernel</a>`,
			),
			403,
			nonce,
		);
	}
	let totp: AdminTotpConfig;
	try {
		totp = await resolveAdminTotp(envTotp, db, session.sub, env.cookieSecret);
	} catch {
		return htmlResponse(
			gateHtml(
				"2FA check failed",
				"Could not read 2FA configuration. Try again shortly.",
				`<a class="btn" href="/">Back to unkernel</a>`,
			),
			500,
			nonce,
		);
	}
	if (totp.configured) {
		if (!totp.key) {
			return htmlResponse(
				gateHtml(
					"2FA secret invalid",
					"2FA configuration is invalid. Contact the site administrator.",
					`<a class="btn" href="/">Back to unkernel</a>`,
				),
				503,
				nonce,
			);
		}
		if (!(await isAdmin2faVerified(req, env, session, now))) {
			return htmlResponse(twoFaGateHtml(session.email, nonce, totp.source === "db"), 200, nonce);
		}
	}
	return htmlResponse(dashboardHtml(session.email, nonce, totp.configured, totp.source ?? "none"), 200, nonce);
}
