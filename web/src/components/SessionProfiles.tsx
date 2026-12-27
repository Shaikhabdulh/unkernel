// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Settings -> Session controls for multi-user profiles, portable local backups
// (.kwsparse.gz / .kwprofile), and backup-only Google Drive sync.
import { useCallback, useEffect, useRef, useState } from "react";
import { encodeKwProfile } from "../archive.ts";
import { fetchAuthStatus, getAccessToken, logoutGoogle, startGoogleLogin } from "../auth-client.ts";
import { allowLeave } from "../autosuspend.ts";
import { GoogleDriveBackupClient, type DriveBackupSummary } from "../drive-backup.ts";
import { DRIVE_AUTOSAVE_OPTIONS, setDriveActivity, type DriveAutoSaveStatus } from "../drive-autosave.ts";
import { KW } from "../kw.ts";
import { DEFAULT_PROFILE_ID, type ProfileRecord } from "../profiles.ts";
import { H3 } from "./AppShell.tsx";

const fmtBytes = (n: number): string => {
	if (n < 1024) return `${n} B`;
	if (n < 1048576) return `${(n / 1024).toFixed(1)} KiB`;
	return `${(n / 1048576).toFixed(1)} MiB`;
};

const fmtRelative = (ms: number): string => {
	if (!ms || ms <= 0) return "";
	const sec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
	if (sec < 60) return "just now";
	const min = Math.floor(sec / 60);
	if (min < 60) return `${min}m ago`;
	const hr = Math.floor(min / 60);
	if (hr < 24) return `${hr}h ago`;
	const day = Math.floor(hr / 24);
	return `${day}d ago`;
};

const fmtDateTime = (ms: number): string => {
	if (!ms || ms <= 0) return "unknown date";
	const rel = fmtRelative(ms);
	return `${new Date(ms).toLocaleString()}${rel ? ` (${rel})` : ""}`;
};

const STATUS_BADGE: Record<DriveAutoSaveStatus["state"], { label: string; cls: string }> = {
	off: { label: "Manual", cls: "bg-bg/70 text-faint border-line" },
	idle: { label: "Scheduled", cls: "bg-accent/10 text-accent border-accent/30" },
	saving: { label: "Saving…", cls: "bg-accent/15 text-accent border-accent/40" },
	saved: { label: "Synced", cls: "bg-ok/15 text-ok border-ok/30" },
	unchanged: { label: "Up to date", cls: "bg-ok/10 text-ok border-ok/25" },
	paused: { label: "Paused", cls: "bg-warn/15 text-warn border-warn/30" },
	error: { label: "Error", cls: "bg-err/15 text-err border-err/30" },
};

function downloadBlob(blob: Blob, filename: string): void {
	const a = document.createElement("a");
	a.href = URL.createObjectURL(blob);
	a.download = filename;
	document.body.append(a);
	a.click();
	a.remove();
	setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}

export function SessionProfiles() {
	const [profiles, setProfiles] = useState<ProfileRecord[]>([]);
	const [activeId, setActiveId] = useState<string>(DEFAULT_PROFILE_ID);
	const [newName, setNewName] = useState("");
	const [includeSnap, setIncludeSnap] = useState(false);
	const [importAsNew, setImportAsNew] = useState(true);
	const [busy, setBusy] = useState<string | null>(null);
	const [note, setNote] = useState<string | null>(null);
	const [backups, setBackups] = useState<DriveBackupSummary[]>([]);
	const [authConfigured, setAuthConfigured] = useState<boolean>(Boolean(KW.authConfigured));
	const [userEmail, setUserEmail] = useState<string | null>(KW.authUser?.email ?? null);
	const [autoSave, setAutoSave] = useState<DriveAutoSaveStatus>(() => KW.driveAutoSave?.getStatus() ?? {
		minutes: 0,
		state: "off",
		lastSavedAt: null,
		lastCheckedAt: null,
		nextRunAt: null,
		message: null,
	});
	const fileRef = useRef<HTMLInputElement>(null);

	const refreshProfiles = useCallback(async () => {
		if (!KW.profiles) return;
		setActiveId(KW.profiles.getActiveId());
		setProfiles(await KW.profiles.list());
	}, []);

	const refreshDrive = useCallback(async () => {
		if (KW.authConfigured === undefined) {
			const st = await fetchAuthStatus();
			KW.authConfigured = st.configured;
			setAuthConfigured(st.configured);
			if (st.signedIn && st.user && !KW.authUser) KW.authUser = st.user;
		} else {
			setAuthConfigured(KW.authConfigured);
		}
		if (!KW.authConfigured || !KW.authUser) { setBackups([]); setUserEmail(null); return; }
		setUserEmail(KW.authUser.email);
		try {
			const client = new GoogleDriveBackupClient({ getToken: async (o) => (await getAccessToken(o)).accessToken });
			setBackups(await client.listBackups());
		} catch (e) {
			setNote(`Drive: ${(e as Error)?.message ?? e}`);
		}
	}, []);

	useEffect(() => {
		let stopped = false;
		let unsub: (() => void) | undefined;
		let timer: ReturnType<typeof setTimeout> | null = null;
		const attach = () => {
			if (stopped) return;
			if (KW.profiles) void refreshProfiles();
			if (KW.driveAutoSave && !unsub) unsub = KW.driveAutoSave.subscribe(setAutoSave);
			if (!KW.profiles || !KW.driveAutoSave) timer = setTimeout(attach, 150);
		};
		attach();
		void refreshDrive();
		return () => {
			stopped = true;
			if (timer !== null) clearTimeout(timer);
			unsub?.();
		};
	}, [refreshProfiles, refreshDrive]);

	const switchProfile = async (id: string) => {
		if (!KW.profiles) return;
		setBusy("Switching…");
		try {
			await KW.sync?.();
			KW.profiles.setActiveId(id);
			const u = new URL(location.href);
			u.searchParams.set("profile", id);
			allowLeave();
			location.assign(u);
		} finally {
			setBusy(null);
		}
	};

	const createProfile = async () => {
		if (!KW.profiles || !newName.trim()) return;
		setBusy("Creating…");
		try {
			const rec = await KW.profiles.create(newName);
			setNewName("");
			setNote(`Created profile "${rec.name}".`);
			await refreshProfiles();
		} catch (e) {
			setNote(`Create failed: ${(e as Error)?.message ?? e}`);
		} finally {
			setBusy(null);
		}
	};

	const renameProfile = async (p: ProfileRecord) => {
		if (!KW.profiles) return;
		const next = prompt(`Rename profile "${p.name}":`, p.name);
		if (!next || !next.trim()) return;
		try {
			await KW.profiles.rename(p.id, next);
			await refreshProfiles();
		} catch (e) {
			setNote(`Rename failed: ${(e as Error)?.message ?? e}`);
		}
	};

	const deleteProfile = async (p: ProfileRecord) => {
		if (!KW.profiles || p.id === DEFAULT_PROFILE_ID) return;
		if (!confirm(`Delete profile "${p.name}" and its /data disk? This cannot be undone.`)) return;
		setBusy("Deleting…");
		try {
			await KW.profiles.remove(p.id);
			setNote(`Deleted profile "${p.name}".`);
			if (p.id === activeId) {
				const u = new URL(location.href);
				u.searchParams.delete("profile");
				allowLeave();
				location.assign(u);
				return;
			}
			await refreshProfiles();
		} catch (e) {
			setNote(`Delete failed: ${(e as Error)?.message ?? e}`);
		} finally {
			setBusy(null);
		}
	};

	const exportLocal = async () => {
		if (!KW.profiles) return;
		setBusy(includeSnap ? "Exporting archive…" : "Exporting disk…");
		setNote(null);
		try {
			const blob = await KW.profiles.exportArchive(activeId, { includeSnapshot: includeSnap });
			const ext = includeSnap ? "kwprofile" : "kwsparse.gz";
			const cur = profiles.find((p) => p.id === activeId)?.diskName ?? "kwdata";
			const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
			downloadBlob(blob, `${cur}-${stamp}.${ext}`);
			setNote(`Exported ${fmtBytes(blob.size)} (.${ext}).`);
		} catch (e) {
			setNote(`Export failed: ${(e as Error)?.message ?? e}`);
		} finally {
			setBusy(null);
		}
	};

	const importLocal = async (file: File) => {
		if (!KW.profiles) return;
		setBusy("Importing…");
		setNote(null);
		try {
			const res = await KW.profiles.importArchive(file, importAsNew ? {} : { targetProfileId: activeId });
			const skipped = res.snapshotSkipReason ? ` Skipped live snapshot: ${res.snapshotSkipReason}.` : "";
			setNote(`Imported "${res.profile.name}".${skipped}`);
			await refreshProfiles();
			if (!importAsNew && res.profile.id === activeId) {
				allowLeave();
				location.reload();
			}
		} catch (e) {
			const extra = !importAsNew ? " If the active disk was detached, reload the page." : "";
			setNote(`Import failed: ${(e as Error)?.message ?? e}.${extra}`);
		} finally {
			setBusy(null);
		}
	};

	const saveToDrive = async () => {
		if (!KW.backupToDrive) return;
		setBusy("Saving to Google Drive…");
		setNote(null);
		try {
			const saved = await KW.backupToDrive({ includeSnapshot: includeSnap });
			setNote(`Saved "${saved.name}" to Google Drive (${fmtBytes(saved.diskBytes)} disk${saved.snapshotBytes ? ` + ${fmtBytes(saved.snapshotBytes)} session` : ""}).`);
			await refreshDrive();
		} catch (e) {
			setNote(`Drive backup failed: ${(e as Error)?.message ?? e}`);
		} finally {
			setBusy(null);
		}
	};

	const restoreFromDrive = async (summary: DriveBackupSummary) => {
		if (!KW.restoreFromDrive) return;
		setBusy("Restoring from Google Drive…");
		setNote(null);
		try {
			const res = await KW.restoreFromDrive(summary, { asNewProfile: importAsNew });
			const skipped = res.snapshotSkipReason ? ` Skipped live snapshot: ${res.snapshotSkipReason}.` : "";
			setNote(`Restored "${res.profile.name}" from Drive.${skipped}`);
			await refreshProfiles();
			if (res.profile.id === activeId) {
				allowLeave();
				location.reload();
			}
		} catch (e) {
			setNote(`Drive restore failed: ${(e as Error)?.message ?? e}`);
		} finally {
			setBusy(null);
		}
	};

	const deleteDriveBackup = async (summary: DriveBackupSummary) => {
		const taken = summary.exportedAt > 0 ? ` taken ${new Date(summary.exportedAt).toLocaleString()}` : "";
		if (!confirm(`Delete Google Drive backup "${summary.name}"${taken}? Your local browser data will not be touched.`)) return;
		setBusy("Deleting from Google Drive…");
		setDriveActivity(`Deleting "${summary.name}" from Drive…`, "active");
		setNote(null);
		try {
			const client = new GoogleDriveBackupClient({ getToken: async (o) => (await getAccessToken(o)).accessToken });
			await client.deleteBackup(summary);
			await refreshDrive();
			setDriveActivity(`Deleted "${summary.name}" from Drive`, "ok");
			setNote(`Deleted Google Drive backup "${summary.name}" and any orphaned files from your Drive app folder. (Drive's Storage meter can take a few minutes to update; local browser data is unchanged.)`);
		} catch (e) {
			setDriveActivity("Drive delete failed", "err", 4000);
			setNote(`Drive delete failed: ${(e as Error)?.message ?? e}`);
		} finally {
			setBusy(null);
		}
	};

	const downloadDriveBackup = async (summary: DriveBackupSummary) => {
		setBusy("Downloading backup from Drive…");
		setDriveActivity(`Downloading "${summary.name}" from Drive…`, "active");
		setNote(null);
		try {
			const client = new GoogleDriveBackupClient({ getToken: async (o) => (await getAccessToken(o)).accessToken });
			const decoded = await client.loadBackup(summary, (step) => setDriveActivity(`Downloading: ${step}`, "active"));
			const packed = encodeKwProfile(decoded.manifest, decoded.disk, decoded.snapshot);
			const safe = summary.name.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-|-$/g, "") || "profile";
			downloadBlob(new Blob([packed as Uint8Array<ArrayBuffer>], { type: "application/octet-stream" }), `${safe}.kwprofile`);
			setDriveActivity(`Downloaded "${summary.name}"`, "ok");
			setNote(`Downloaded "${summary.name}" (${fmtBytes(packed.byteLength)}).`);
		} catch (e) {
			setDriveActivity("Drive download failed", "err", 4000);
			setNote(`Drive download failed: ${(e as Error)?.message ?? e}`);
		} finally {
			setBusy(null);
		}
	};

	const totalDriveBytes = backups.reduce((sum, b) => sum + b.diskBytes + b.snapshotBytes, 0);
	const badge = STATUS_BADGE[autoSave.state];

	const signIn = () => {
		if (!confirm("Redirecting to Google will leave this running page. Unsaved changes in /tmp will be lost. Continue?")) return;
		try { sessionStorage.removeItem("kw-auth-mode"); } catch {}
		startGoogleLogin(location.pathname + location.search);
	};

	const signOut = async () => {
		await logoutGoogle();
		try { sessionStorage.removeItem("kw-auth-mode"); } catch {}
		KW.authUser = null;
		setUserEmail(null);
		setBackups([]);
		setNote("Signed out of Google.");
	};

	return (
		<div className="mt-5 flex flex-col gap-5">
			{note && <p role="status" className="border-l-2 border-accent pl-3 text-[12px] text-fg">{note}</p>}

			<div>
				<H3>Profiles</H3>
				<p className="mb-2 text-[12px] text-muted">
					Each profile has its own isolated <code>/data</code> disk, snapshot, and settings. Two profiles can run side by side in separate tabs.
				</p>
				<ul className="mb-3 flex flex-col gap-1.5">
					{profiles.map((p) => {
						const isActive = p.id === activeId;
						const tabUrl = new URL(location.href);
						tabUrl.searchParams.set("profile", p.id);
						return (
							<li key={p.id} className="flex flex-wrap items-center gap-2 rounded-md border border-line px-2.5 py-1.5">
								<span className="text-[12.5px] font-medium text-fg" title={`Disk: ${p.diskName}`}>{p.name}</span>
								{isActive && <span className="rounded bg-accent/15 px-1.5 py-0.5 text-[10.5px] text-accent">active</span>}
								<span className="mr-auto text-[11px] text-faint">{p.diskName}</span>
								{!isActive && <button type="button" className="btn btn-sm" disabled={!!busy} onClick={() => void switchProfile(p.id)}>Switch</button>}
								<a className="btn btn-sm" href={tabUrl.toString()} target="_blank" rel="noreferrer">New tab</a>
								<button type="button" className="btn btn-sm" disabled={!!busy} onClick={() => void renameProfile(p)}>Rename</button>
								<button type="button" className="btn btn-sm" disabled={!!busy || p.id === DEFAULT_PROFILE_ID} onClick={() => void deleteProfile(p)}>Delete</button>
							</li>
						);
					})}
				</ul>
				<div className="flex gap-2">
					<input
						type="text"
						value={newName}
						onChange={(e) => setNewName(e.currentTarget.value)}
						placeholder="New profile name"
						className="field h-8 min-w-0 flex-1 px-2.5 text-[12.5px]"
					/>
					<button type="button" className="btn btn-sm" disabled={!!busy || !newName.trim()} onClick={() => void createProfile()}>New profile</button>
				</div>
			</div>

			<div>
				<H3>Portable backups</H3>
				<p className="mb-2 text-[12px] text-muted">
					<code>.kwsparse.gz</code> works across any machine, CPU count, or kernel release. A live session snapshot only resumes on the exact same profile, release, and settings (and is safely skipped otherwise).
				</p>
				<label className="mb-2 flex cursor-pointer items-center gap-2 text-[12px] text-muted">
					<input type="checkbox" checked={includeSnap} onChange={(e) => setIncludeSnap(e.currentTarget.checked)} />
					Include running session (this device/release only)
				</label>
				<label className="mb-3 flex cursor-pointer items-center gap-2 text-[12px] text-muted">
					<input type="checkbox" checked={importAsNew} onChange={(e) => setImportAsNew(e.currentTarget.checked)} />
					Import/restore as a new profile (safest; never overwrites current data)
				</label>
				<div className="flex flex-wrap gap-2">
					<button type="button" className="btn btn-sm" disabled={!!busy} onClick={() => void exportLocal()}>
						{includeSnap ? "Export .kwprofile" : "Export .kwsparse.gz"}
					</button>
					<button type="button" className="btn btn-sm" disabled={!!busy} onClick={() => { if (fileRef.current) { fileRef.current.value = ""; fileRef.current.click(); } }}>
						Import backup…
					</button>
					<input
						ref={fileRef}
						type="file"
						accept=".kwprofile,.gz,.kwsparse,application/gzip,application/octet-stream"
						hidden
						onChange={(e) => { const f = e.currentTarget.files?.[0]; if (f) void importLocal(f); }}
					/>
				</div>
			</div>

			<div>
				<H3>Google Drive sync</H3>
				{!authConfigured ? (
					<p className="text-[12px] text-faint">Google OAuth is not configured on this server. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI, and SESSION_COOKIE_SECRET to enable Drive backups.</p>
				) : !userEmail ? (
					<div className="flex flex-wrap items-center gap-2">
						<button type="button" className="btn btn-primary btn-sm" onClick={signIn}>Sign in with Google</button>
						<span className="text-[11.5px] text-faint">Saves backups privately in your Drive app folder.</span>
					</div>
				) : (
					<div className="flex flex-col gap-3">
						<div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-bg/40 px-3 py-2.5 text-[12px]">
							<div className="min-w-0">
								<div className="truncate font-medium text-fg">{userEmail}</div>
								<div className="text-[11px] text-faint">
									{backups.length === 0
										? "No backups in Drive yet"
										: `${backups.length} backup${backups.length === 1 ? "" : "s"} · ${fmtBytes(totalDriveBytes)} in Drive`}
								</div>
							</div>
							<div className="flex flex-wrap items-center gap-1.5">
								<button type="button" className="btn btn-primary btn-sm" disabled={!!busy} onClick={() => void saveToDrive()}>Save to Drive</button>
								<button type="button" className="btn btn-sm" disabled={!!busy} onClick={() => void refreshDrive()}>Refresh</button>
								<button type="button" className="btn btn-sm" disabled={!!busy} onClick={() => void signOut()}>Sign out</button>
							</div>
						</div>

						<div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line px-3 py-2 text-[12px]">
							<div className="flex flex-wrap items-center gap-2">
								<span id="drive-autosave-label" className="text-muted">Auto-save</span>
								<div role="radiogroup" aria-labelledby="drive-autosave-label" className="flex flex-wrap items-center gap-1 select-none">
									{DRIVE_AUTOSAVE_OPTIONS.map((m) => {
										const active = autoSave.minutes === m;
										return (
											<button
												key={m}
												type="button"
												role="radio"
												aria-checked={active}
												id={`drive-autosave-${m}`}
												className={`rounded-md border px-2 py-0.5 text-[11.5px] font-medium transition-colors cursor-pointer ${
													active
														? "border-accent/60 bg-accent/15 text-accent"
														: "border-line bg-bg/40 text-muted hover:border-ink/25 hover:text-fg"
												}`}
												onClick={() => KW.driveAutoSave?.setMinutes(m)}
											>
												{m === 0 ? "Off" : `${m}m`}
											</button>
										);
									})}
								</div>
								<span className={`rounded-full border px-2 py-0.5 text-[10.5px] font-medium ${badge.cls}`}>{badge.label}</span>
							</div>
							<div className="text-[11px] text-faint">
								{autoSave.lastSavedAt ? `Last saved ${fmtDateTime(autoSave.lastSavedAt)}` : autoSave.message ?? "Saves disk only (.kwsparse.gz)"}
							</div>
						</div>

						{autoSave.message && autoSave.lastSavedAt && (
							<p className="text-[11.5px] text-muted">{autoSave.message}</p>
						)}

						<div className="flex flex-col gap-2">
							<div className="flex items-center justify-between">
								<span className="text-[11.5px] font-medium uppercase tracking-wide text-faint">Saved Drive backups</span>
								{busy && <span className="text-[11px] text-accent">{busy}</span>}
							</div>
							{backups.length === 0 ? (
								<div className="rounded-lg border border-dashed border-line px-3 py-4 text-center text-[12px] text-faint">
									No saved backups in Google Drive yet. Click <strong>Save to Drive</strong> to create your first backup.
								</div>
							) : (
								<ul className="flex flex-col gap-2">
									{backups.map((b) => (
										<li key={b.manifestFileId} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-bg/30 px-3 py-2.5">
											<div className="min-w-0 flex-1">
												<div className="flex flex-wrap items-center gap-1.5">
													<span className="truncate text-[13px] font-medium text-fg">{b.name}</span>
													{b.distro && <span className="rounded border border-line bg-surface px-1.5 py-0.5 text-[10.5px] text-muted">{b.distro}</span>}
													{b.snapshotBytes > 0 && <span className="rounded border border-accent/30 bg-accent/10 px-1.5 py-0.5 text-[10.5px] text-accent">+ session</span>}
												</div>
												<div className="mt-0.5 text-[11.5px] text-muted">
													Taken {fmtDateTime(b.exportedAt)}
												</div>
												<div className="mt-0.5 text-[11px] text-faint">
													{fmtBytes(b.diskBytes)} disk{b.snapshotBytes > 0 ? ` + ${fmtBytes(b.snapshotBytes)} session` : ""} · ID: <code>{b.profileId}</code>
												</div>
											</div>
											<div className="flex shrink-0 flex-wrap items-center gap-1.5">
												<button type="button" className="btn btn-primary btn-sm" disabled={!!busy} onClick={() => void restoreFromDrive(b)}>Restore</button>
												<button type="button" className="btn btn-sm" disabled={!!busy} onClick={() => void downloadDriveBackup(b)}>Download</button>
												<button
													type="button"
													className="btn btn-sm border-err/40 text-err hover:bg-err/10"
													disabled={!!busy}
													onClick={() => void deleteDriveBackup(b)}
												>
													Delete
												</button>
											</div>
										</li>
									))}
								</ul>
							)}
						</div>

						<details className="rounded-lg border border-line bg-bg/30 px-3 py-2.5 text-[11.5px] leading-relaxed text-muted">
							<summary className="cursor-pointer select-none font-medium text-fg">Where backups live &amp; how limits work</summary>
							<div className="mt-2.5 overflow-x-auto">
								<table className="w-full border-collapse text-left text-[11.5px]">
									<thead>
										<tr className="border-b border-line text-faint">
											<th className="py-1 pr-3 font-medium">Item</th>
											<th className="py-1 pr-3 font-medium">Belongs to</th>
											<th className="py-1 font-medium">How it works / limit</th>
										</tr>
									</thead>
									<tbody className="divide-y divide-line/60">
										<tr>
											<td className="py-1.5 pr-3 text-fg">Backup storage</td>
											<td className="py-1.5 pr-3">Your Google Drive</td>
											<td className="py-1.5">Uses your own Drive space (e.g. 15 GB free). 1 copy per profile; older copies are replaced.</td>
										</tr>
										<tr>
											<td className="py-1.5 pr-3 text-fg">File location</td>
											<td className="py-1.5 pr-3">Hidden app folder</td>
											<td className="py-1.5">Stored in <code>drive.appdata</code> (not in <em>My Drive</em>). unkernel cannot read your personal files. Manage/delete in <strong>Drive → Settings (⚙) → Manage apps → unkernel</strong>.</td>
										</tr>
										<tr>
											<td className="py-1.5 pr-3 text-fg">Per-user API limit</td>
											<td className="py-1.5 pr-3">Your account</td>
											<td className="py-1.5">~325,000 quota units/min per user. Unchanged disks cost <strong>0 API calls</strong>.</td>
										</tr>
										<tr>
											<td className="py-1.5 pr-3 text-fg">Shared API limit</td>
											<td className="py-1.5 pr-3">This app</td>
											<td className="py-1.5">No flat daily cap on direct Drive API v3 (~1,000,000 units/min shared). Auto-save turns on at <strong>15 min</strong> after your first save/restore (unless set Off) and pauses &amp; retries automatically on HTTP <code>429</code> or offline.</td>
										</tr>
										<tr>
											<td className="py-1.5 pr-3 text-fg">Setup &amp; privacy</td>
											<td className="py-1.5 pr-3">Automatic</td>
											<td className="py-1.5">No Google Cloud setup needed. Tokens stay outside Linux; changes between saves stay safely in this browser&apos;s local OPFS disk.</td>
										</tr>
									</tbody>
								</table>
							</div>
						</details>
					</div>
				)}
			</div>
		</div>
	);
}
