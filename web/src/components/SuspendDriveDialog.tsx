// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Confirmation popup shown when clicking Suspend while Google OAuth is enabled:
// lets the user back up to Google Drive (with live loading state) or sign in
// first, or suspend locally only.
import { useEffect, useState } from "react";
import { startGoogleLogin } from "../auth-client.ts";
import { subscribeDriveActivity, subscribeSuspendDrivePrompt, type DriveActivityState } from "../drive-autosave.ts";
import { KW } from "../kw.ts";

export function SuspendDriveDialog() {
	const [open, setOpen] = useState(false);
	const [phase, setPhase] = useState<"ask" | "saving" | "auth" | "err">("ask");
	const [errMsg, setErrMsg] = useState<string | null>(null);
	const [activity, setActivity] = useState<DriveActivityState | null>(null);

	useEffect(() => {
		const unsubPrompt = subscribeSuspendDrivePrompt(() => {
			setPhase("ask");
			setErrMsg(null);
			setOpen(true);
		});
		const unsubAct = subscribeDriveActivity(setActivity);
		return () => { unsubPrompt(); unsubAct(); };
	}, []);

	if (!open) return null;

	const user = KW.authUser ?? null;
	const busy = phase === "saving" || phase === "auth";

	const close = () => { if (!busy) setOpen(false); };

	const suspendLocally = () => {
		setOpen(false);
		KW.ui?.suspend({ skipDrivePrompt: true });
	};

	const saveDriveAndSuspend = async () => {
		if (!KW.backupToDrive || !KW.suspend) {
			suspendLocally();
			return;
		}
		setPhase("saving");
		setErrMsg(null);
		try {
			await KW.backupToDrive({ includeSnapshot: false });
			setOpen(false);
			KW.ui?.suspend({ skipDrivePrompt: true });
		} catch (e) {
			setErrMsg((e as Error)?.message ?? String(e));
			setPhase("err");
		}
	};

	const signInFirst = async () => {
		setPhase("auth");
		setErrMsg(null);
		try {
			// Save local session first so nothing in memory is lost across the OAuth redirect.
			if (KW.suspend) await KW.suspend();
			try { sessionStorage.removeItem("kw-auth-mode"); } catch {}
			startGoogleLogin(location.pathname + location.search);
		} catch (e) {
			setErrMsg((e as Error)?.message ?? String(e));
			setPhase("err");
		}
	};

	return (
		<div
			role="dialog"
			aria-modal="true"
			aria-labelledby="suspend-drive-title"
			className="fixed inset-0 z-[9998] flex items-center justify-center bg-bg/65 p-4 backdrop-blur-sm"
			onClick={(e) => { if (e.target === e.currentTarget) close(); }}
		>
			<div className="w-full max-w-md rounded-xl border border-line bg-surface p-5 text-fg shadow-2xl">
				<h2 id="suspend-drive-title" className="text-[15px] font-semibold tracking-tight text-fg">
					Save to Google Drive before suspending?
				</h2>

				{phase === "saving" || phase === "auth" ? (
					<div className="mt-4 flex items-center gap-3 rounded-lg border border-accent/30 bg-accent/10 px-3.5 py-3 text-[12.5px]">
						<span
							aria-hidden="true"
							className="h-4 w-4 shrink-0 animate-spin rounded-full border-2 border-accent/30 border-t-accent"
						/>
						<span className="text-fg">
							{phase === "auth"
								? "Saving local session before redirecting to Google…"
								: (activity?.text ?? "Uploading backup to Google Drive…")}
						</span>
					</div>
				) : (
					<p className="mt-2 text-[12.5px] leading-relaxed text-muted">
						{user ? (
							<>
								Suspend always saves your running system locally in this browser. Also upload your <code>/data</code> disk (<code>.kwsparse.gz</code>) to <strong>{user.email}</strong>&apos;s private Google Drive app folder?
							</>
						) : (
							<>
								Suspend always saves your running system locally in this browser. Sign in with Google to back up your <code>/data</code> disk to your private Drive app folder (your current session is saved first).
							</>
						)}
					</p>
				)}

				{errMsg && (
					<p role="alert" className="mt-3 rounded-md border border-err/40 bg-err/10 px-3 py-2 text-[12px] text-err">
						{errMsg}
					</p>
				)}

				<div className="mt-5 flex flex-wrap justify-end gap-2">
					<button id="suspend-drive-cancel" type="button" className="btn btn-sm" disabled={busy} onClick={close}>
						Cancel
					</button>
					<button id="suspend-drive-local" type="button" className="btn btn-sm" disabled={busy} onClick={suspendLocally}>
						Suspend locally
					</button>
					{user ? (
						<button id="suspend-drive-save" type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => void saveDriveAndSuspend()}>
							{phase === "err" ? "Retry Drive & Suspend" : "Save to Drive & Suspend"}
						</button>
					) : (
						<button id="suspend-drive-signin" type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => void signInFirst()}>
							Sign in with Google
						</button>
					)}
				</div>
			</div>
		</div>
	);
}
