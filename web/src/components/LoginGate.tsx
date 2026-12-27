// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Simple pre-boot login screen rendered after preflight() passes and before
// boot.ts loads, so the kernel does not download until the user chooses.
import type { AuthStatus, AuthUser } from "../auth-client.ts";
import type { DriveBackupSummary } from "../drive-backup.ts";

export type LoginChoice =
	| { mode: "local" }
	| { mode: "google"; user: AuthUser; restore?: DriveBackupSummary };

export interface LoginGateProps {
	status: AuthStatus;
	backups: DriveBackupSummary[];
	loadingBackups: boolean;
	error: string | null;
	onSignIn: () => void;
	onSignOut: () => void;
	onChoose: (choice: LoginChoice) => void;
}

const fmtBytes = (n: number): string => {
	if (n < 1024) return `${n} B`;
	if (n < 1048576) return `${(n / 1024).toFixed(1)} KiB`;
	return `${(n / 1048576).toFixed(1)} MiB`;
};

const fmtDate = (ms: number): string => (ms > 0 ? new Date(ms).toLocaleString() : "unknown date");

/** Pre-boot entry card: Continue with Google (Drive backup sync) or Continue locally. */
export function LoginGate({ status, backups, loadingBackups, error, onSignIn, onSignOut, onChoose }: LoginGateProps) {
	const user = status.signedIn ? status.user : undefined;
	return (
		<div className="fixed inset-0 flex items-center justify-center bg-bg p-4 text-fg">
			<main className="w-full max-w-md rounded-xl border border-line bg-surface p-6 shadow-2xl">
				<header className="mb-5">
					<h1 className="text-lg font-semibold tracking-tight text-fg">unkernel</h1>
					<p className="mt-1 text-[13px] text-muted">
						Linux in your browser. Work locally at full speed, and optionally sync backups to your own Google Drive.
					</p>
				</header>

				{error && (
					<p role="alert" className="mb-4 rounded-md border border-err/40 bg-err/10 px-3 py-2 text-[12.5px] text-err">
						{error}
					</p>
				)}

				{!user ? (
					<div className="flex flex-col gap-2.5">
						<button
							id="login-google"
							type="button"
							className="btn btn-primary w-full justify-center py-2.5 text-[13px]"
							onClick={onSignIn}
						>
							Continue with Google
						</button>
						<button
							id="login-local"
							type="button"
							className="btn w-full justify-center py-2.5 text-[13px]"
							onClick={() => onChoose({ mode: "local" })}
						>
							Continue locally (no sign-in)
						</button>
						<p className="mt-2 text-[11.5px] text-faint">
							Tokens stay outside Linux. Backups are stored privately in your Google Drive app folder.
						</p>
					</div>
				) : (
					<div className="flex flex-col gap-4">
						<div className="flex items-center gap-3 rounded-lg border border-line bg-bg/50 px-3 py-2.5">
							{user.picture && (
								<img src={user.picture} alt="" crossOrigin="anonymous" referrerPolicy="no-referrer" className="h-9 w-9 rounded-full object-cover" />
							)}
							<div className="min-w-0 flex-1">
								<div className="truncate text-[13px] font-medium text-fg">{user.name}</div>
								<div className="truncate text-[11.5px] text-faint">{user.email}</div>
							</div>
							<button id="login-signout" type="button" className="btn btn-sm" onClick={onSignOut}>Sign out</button>
						</div>

						<section aria-label="Google Drive backups">
							<h2 className="mb-2 text-[12px] font-medium text-muted">Saved Drive backups</h2>
							{loadingBackups ? (
								<p className="text-[12.5px] text-faint">Checking Google Drive…</p>
							) : backups.length === 0 ? (
								<p className="text-[12.5px] text-faint">No saved backups found in Google Drive yet.</p>
							) : (
								<ul className="flex flex-col gap-2">
									{backups.map((b) => (
										<li key={b.profileId} className="flex items-center justify-between gap-2 rounded-lg border border-line px-3 py-2">
											<div className="min-w-0">
												<div className="truncate text-[13px] font-medium text-fg">{b.name}</div>
												<div className="truncate text-[11px] text-faint">
													{b.distro ? `${b.distro} · ` : ""}{fmtBytes(b.diskBytes)}
													{b.snapshotBytes > 0 ? ` + ${fmtBytes(b.snapshotBytes)} session` : ""} · {fmtDate(b.exportedAt)}
												</div>
											</div>
											<button
												type="button"
												className="btn btn-primary btn-sm shrink-0"
												onClick={() => onChoose({ mode: "google", user, restore: b })}
											>
												Restore
											</button>
										</li>
									))}
								</ul>
							)}
						</section>

						<div className="flex flex-wrap gap-2">
							<button
								id="login-start-fresh"
								type="button"
								className="btn flex-1 justify-center py-2 text-[13px]"
								onClick={() => onChoose({ mode: "google", user })}
							>
								Start with local profile
							</button>
							<button
								id="login-local-fallback"
								type="button"
								className="btn btn-sm"
								onClick={() => onChoose({ mode: "local" })}
							>
								Continue offline
							</button>
						</div>
					</div>
				)}
			</main>
		</div>
	);
}
