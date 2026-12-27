// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Non-intrusive top-right floating indicator for Google Drive backup/restore/sync.
import { useEffect, useState } from "react";
import { subscribeDriveActivity, type DriveActivityState } from "../drive-autosave.ts";

/** Always-on-top, pointer-events-none status pill shown while Drive ops run. */
export function DriveActivityPill() {
	const [activity, setActivity] = useState<DriveActivityState | null>(null);
	useEffect(() => subscribeDriveActivity(setActivity), []);
	if (!activity) return null;
	const toneCls = activity.tone === "ok"
		? "border-ok/40 text-ok"
		: activity.tone === "err"
			? "border-err/40 text-err"
			: "border-accent/40 text-fg";
	return (
		<div
			role="status"
			aria-live="polite"
			className={`pointer-events-none fixed top-3 right-3 z-[9999] flex max-w-[320px] items-center gap-2 rounded-full border bg-surface/95 px-3 py-1.5 text-[12px] font-medium shadow-lg backdrop-blur ${toneCls}`}
		>
			{activity.tone === "active" && (
				<span
					aria-hidden="true"
					className="h-3.5 w-3.5 shrink-0 animate-spin rounded-full border-2 border-accent/30 border-t-accent"
				/>
			)}
			{activity.tone === "ok" && <span aria-hidden="true">✓</span>}
			{activity.tone === "err" && <span aria-hidden="true">!</span>}
			<span className="truncate">{activity.text}</span>
		</div>
	);
}
