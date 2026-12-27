// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Standalone server-rendered read-only /admin page. Uses strict nonce CSP and
// DOM textContent rendering so untrusted user names/emails can never run script.
import { isAdminSession } from "./access-db.ts";
import { parseCookies, unsealCookie, type AuthEnv, type AuthSession } from "./auth-crypto.ts";
import { emitObsLog, reqCountry } from "./obs-log.ts";

const AUTH_COOKIE = "kw_auth";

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
:root{color-scheme:dark light;--bg:#0b0d10;--surface:#13171d;--line:#232934;--fg:#e6ebf2;--muted:#98a2b3;--faint:#6b7482;--accent:#60a5fa;--badge:#1d2531;--warn-bg:#2a2210;--warn-line:#6a521b;--warn-fg:#facc15;--err-bg:#2b1416;--err-line:#6b262d;--err-fg:#f87171}
@media(prefers-color-scheme:light){:root{--bg:#f6f8fa;--surface:#ffffff;--line:#d8dee4;--fg:#171c22;--muted:#505b68;--faint:#6f7a88;--accent:#2563eb;--badge:#eef2f6;--warn-bg:#fef9c3;--warn-line:#eab308;--warn-fg:#854d0e;--err-bg:#fee2e2;--err-line:#ef4444;--err-fg:#991b1b}}
*{box-sizing:border-box}
body{margin:0;font:13.5px/1.5 ui-sans-serif,system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:1180px;margin:0 auto;padding:24px 16px 48px}
.gate{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:18px 20px}
.gate .card{width:100%;max-width:440px}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}
h1{font-size:18px;margin:0;letter-spacing:-.01em}
h2{font-size:14px;margin:0 0 10px}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.muted{color:var(--muted)}
.faint{color:var(--faint);font-size:12px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;background:var(--badge);border:1px solid var(--line);font-size:11.5px;color:var(--muted)}
.badge-ro{color:var(--accent);border-color:color-mix(in srgb,var(--accent) 45%,transparent)}
.btn{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:8px;border:1px solid var(--line);background:var(--surface);color:var(--fg);font:inherit;font-size:12.5px;text-decoration:none;cursor:pointer}
.btn:hover{border-color:var(--accent)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn-primary{background:var(--accent);border-color:var(--accent);color:#fff}
input,select{padding:6px 10px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--fg);font:inherit;font-size:12.5px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:16px}
.kpi{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.kpi-label{font-size:11.5px;color:var(--muted)}
.kpi-val{font-size:22px;font-weight:600;margin-top:2px;font-variant-numeric:tabular-nums}
.banner{margin-bottom:14px;padding:10px 14px;border-radius:10px;font-size:12.5px;border:1px solid var(--warn-line);background:var(--warn-bg);color:var(--warn-fg)}
.banner-err{border-color:var(--err-line);background:var(--err-bg);color:var(--err-fg)}
.section{margin-top:16px}
.toolbar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px}
.tbl-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px;background:var(--surface)}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top;white-space:nowrap}
tr:last-child td{border-bottom:none}
th{color:var(--muted);font-weight:500;font-size:11.5px;background:color-mix(in srgb,var(--bg) 55%,var(--surface))}
tbody tr.clickable{cursor:pointer}
tbody tr.clickable:hover{background:color-mix(in srgb,var(--accent) 8%,transparent)}
td.ua{max-width:220px;overflow:hidden;text-overflow:ellipsis}
.pager{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:8px;font-size:12px;color:var(--muted)}
.chip{display:inline-flex;align-items:center;gap:6px;padding:3px 8px;border-radius:999px;background:var(--badge);border:1px solid var(--line);font-size:11.5px}
footer{margin-top:20px;font-size:12px;color:var(--faint)}
.hidden{display:none}
`;

function gateHtml(title: string, message: string, actionsHtml: string): string {
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · unkernel Admin</title><style>${BASE_CSS}</style></head>
<body><div class="gate"><main class="card">
<div class="row" style="justify-content:space-between;margin-bottom:10px"><h1>unkernel Admin</h1><span class="badge badge-ro">Read-only</span></div>
<h2 style="margin-bottom:6px">${esc(title)}</h2>
<p class="muted" style="margin:0 0 16px">${esc(message)}</p>
<div class="row">${actionsHtml}</div>
</main></div></body></html>`;
}

function dashboardHtml(adminEmail: string, nonce: string): string {
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>unkernel Admin (Read-only)</title><style>${BASE_CSS}</style></head>
<body><div class="wrap">
<header>
	<div class="row">
		<h1>unkernel Admin</h1>
		<span class="badge badge-ro">Read-only D1</span>
	</div>
	<div class="row">
		<span class="faint mono">${esc(adminEmail)}</span>
		<button id="btn-refresh" type="button" class="btn">Refresh</button>
		<a class="btn" href="/">Back to unkernel</a>
	</div>
</header>

<div id="banner" class="banner hidden" role="status"></div>

<section class="kpis" aria-label="Access summary">
	<div class="kpi"><div class="kpi-label">Total users</div><div class="kpi-val" id="k-users">-</div></div>
	<div class="kpi"><div class="kpi-label">Active (24h)</div><div class="kpi-val" id="k-24h">-</div></div>
	<div class="kpi"><div class="kpi-label">Active (7d)</div><div class="kpi-val" id="k-7d">-</div></div>
	<div class="kpi"><div class="kpi-label">Active (30d)</div><div class="kpi-val" id="k-30d">-</div></div>
	<div class="kpi"><div class="kpi-label">Sign-ins (24h)</div><div class="kpi-val" id="k-si24">-</div></div>
	<div class="kpi"><div class="kpi-label">Token refreshes (24h)</div><div class="kpi-val" id="k-rf24">-</div></div>
</section>

<section class="section">
	<div class="toolbar">
		<h2>Users</h2>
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
				<th>User</th><th>Sign-ins</th><th>Refreshes</th><th>Last event</th>
				<th>Country</th><th>IP hash</th><th>Browser / UA</th><th>First seen</th><th>Last seen</th>
			</tr></thead>
			<tbody id="users-body"><tr><td colspan="9" class="muted">Loading…</td></tr></tbody>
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
			<h2 style="margin:0">Recent access events</h2>
			<span id="user-filter-chip" class="chip hidden">
				<span id="user-filter-label"></span>
				<button id="clear-user-filter" type="button" class="btn" style="padding:1px 6px;font-size:11px">Clear</button>
			</span>
		</div>
		<select id="event-filter" aria-label="Filter event type">
			<option value="">All events</option>
			<option value="sign_in">Sign in</option>
			<option value="token_refresh">Token refresh</option>
			<option value="sign_out">Sign out</option>
		</select>
	</div>
	<div class="tbl-wrap">
		<table>
			<thead><tr>
				<th>Time</th><th>Event</th><th>User</th><th>Country</th><th>IP hash</th><th>Browser / UA</th>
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

<footer>
	Read-only view of authenticated Google OAuth sessions (sign-ins, token refreshes, sign-outs).
	Local-mode anonymous visits are not recorded here; use Cloudflare Workers Analytics for aggregate traffic.
	Client IPs are HMAC-SHA256 hashed and never stored raw. Click any user row to filter their events.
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

	function setBanner(msg, isErr) {
		var b = document.getElementById("banner");
		if (!msg) { b.className = "banner hidden"; b.textContent = ""; return; }
		b.className = isErr ? "banner banner-err" : "banner";
		b.textContent = msg;
	}

	async function getJson(path) {
		var res = await fetch(path, { credentials: "same-origin", cache: "no-store" });
		var body = await res.json().catch(function () { return {}; });
		if (!res.ok) throw new Error(body.error || ("Request failed (" + res.status + ")"));
		return body;
	}

	function emptyRow(tbody, cols, msg) {
		clear(tbody);
		var tr = el("tr");
		var td = el("td", { colspan: String(cols), class: "muted" }, msg);
		tr.appendChild(td);
		tbody.appendChild(tr);
	}

	async function loadOverview() {
		var ov = await getJson("/api/admin/overview");
		var t = ov.totals || {};
		document.getElementById("k-users").textContent = String(t.users ?? 0);
		document.getElementById("k-24h").textContent = String(t.active24h ?? 0);
		document.getElementById("k-7d").textContent = String(t.active7d ?? 0);
		document.getElementById("k-30d").textContent = String(t.active30d ?? 0);
		document.getElementById("k-si24").textContent = String(t.signIns24h ?? 0);
		document.getElementById("k-rf24").textContent = String(t.refreshes24h ?? 0);
		if (!ov.dbBound) {
			setBanner("D1 database binding (DB) is not attached yet. Create the D1 DB, apply web/migrations/0001_access_log.sql, and set database_id in web/wrangler.jsonc.", false);
			emptyRow(document.getElementById("users-body"), 9, "D1 not bound.");
			emptyRow(document.getElementById("events-body"), 6, "D1 not bound.");
			return false;
		}
		setBanner("", false);
		return true;
	}

	async function loadUsers() {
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
			emptyRow(tbody, 9, "No matching users yet.");
		} else {
			data.users.forEach(function (u) {
				var tr = el("tr", { class: "clickable", title: "Click to filter access events for this user" });
				var userTd = el("td");
				userTd.appendChild(el("div", null, u.name || u.email));
				userTd.appendChild(el("div", { class: "faint mono" }, u.email));
				tr.appendChild(userTd);
				tr.appendChild(el("td", null, u.signInCount));
				tr.appendChild(el("td", null, u.refreshCount));
				var evTd = el("td");
				evTd.appendChild(el("span", { class: "badge" }, u.lastEvent));
				tr.appendChild(evTd);
				tr.appendChild(el("td", { class: "mono" }, u.lastCountry || "-"));
				tr.appendChild(el("td", { class: "mono faint" }, u.lastIpHash || "-"));
				tr.appendChild(el("td", { class: "ua faint", title: u.lastUserAgent || "" }, u.lastUserAgent || "-"));
				tr.appendChild(el("td", { class: "faint" }, fmtTime(u.firstSeenAt)));
				tr.appendChild(el("td", null, fmtTime(u.lastSeenAt)));
				tr.addEventListener("click", function () {
					state.eventSub = u.sub;
					state.eventSubLabel = u.email;
					state.eventOffset = 0;
					syncFilterChip();
					loadEvents().catch(function (e) { setBanner(e.message, true); });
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

	async function loadEvents() {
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
				tr.appendChild(el("td", null, fmtTime(ev.at)));
				var evTd = el("td");
				evTd.appendChild(el("span", { class: "badge" }, ev.event));
				tr.appendChild(evTd);
				var userTd = el("td");
				userTd.appendChild(el("div", null, ev.name || ev.email || ev.userSub));
				if (ev.email) userTd.appendChild(el("div", { class: "faint mono" }, ev.email));
				tr.appendChild(userTd);
				tr.appendChild(el("td", { class: "mono" }, ev.country || "-"));
				tr.appendChild(el("td", { class: "mono faint" }, ev.ipHash || "-"));
				tr.appendChild(el("td", { class: "ua faint", title: ev.userAgent || "" }, ev.userAgent || "-"));
				tbody.appendChild(tr);
			});
		}
		var start = data.total === 0 ? 0 : data.offset + 1;
		var end = Math.min(data.total, data.offset + (data.events ? data.events.length : 0));
		document.getElementById("events-info").textContent = start + "–" + end + " of " + data.total;
		document.getElementById("events-prev").disabled = data.offset <= 0;
		document.getElementById("events-next").disabled = data.offset + data.limit >= data.total;
	}

	async function reloadAll() {
		try {
			var bound = await loadOverview();
			if (bound) await Promise.all([loadUsers(), loadEvents()]);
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
			loadUsers().catch(function (e) { setBanner(e.message, true); });
		}, 250);
	});
	document.getElementById("user-sort").addEventListener("change", function (ev) {
		state.userSort = ev.target.value;
		state.userOffset = 0;
		loadUsers().catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("event-filter").addEventListener("change", function (ev) {
		state.eventType = ev.target.value;
		state.eventOffset = 0;
		loadEvents().catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("clear-user-filter").addEventListener("click", function () {
		state.eventSub = "";
		state.eventSubLabel = "";
		state.eventOffset = 0;
		syncFilterChip();
		loadEvents().catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("users-prev").addEventListener("click", function () {
		state.userOffset = Math.max(0, state.userOffset - state.userLimit);
		loadUsers().catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("users-next").addEventListener("click", function () {
		state.userOffset += state.userLimit;
		loadUsers().catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("events-prev").addEventListener("click", function () {
		state.eventOffset = Math.max(0, state.eventOffset - state.eventLimit);
		loadEvents().catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("events-next").addEventListener("click", function () {
		state.eventOffset += state.eventLimit;
		loadEvents().catch(function (e) { setBanner(e.message, true); });
	});
	document.getElementById("btn-refresh").addEventListener("click", reloadAll);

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
): Promise<Response> {
	const nonce = makeNonce();
	if (req.method !== "GET" && req.method !== "HEAD") {
		return new Response("Method Not Allowed", { status: 405, headers: { allow: "GET, HEAD", "cache-control": "no-store" } });
	}
	if (!env) {
		return htmlResponse(
			gateHtml(
				"OAuth not configured",
				"Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI, SESSION_COOKIE_SECRET, and ADMIN_EMAILS before opening /admin.",
				`<a class="btn" href="/">Back to unkernel</a>`,
			),
			503,
			nonce,
		);
	}
	if (adminEmails.size === 0) {
		return htmlResponse(
			gateHtml(
				"ADMIN_EMAILS not set",
				"For safety, /admin stays closed until ADMIN_EMAILS lists at least one verified Google email address.",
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
				"This Google account is not listed in ADMIN_EMAILS (or its email is unverified).",
				`<a class="btn" href="/">Back to unkernel</a>`,
			),
			403,
			nonce,
		);
	}
	return htmlResponse(dashboardHtml(session.email, nonce), 200, nonce);
}
