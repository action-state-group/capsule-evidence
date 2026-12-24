### Added (capsulectl): `verify --bundle` reads files from logs in the newer format

**Update capsulectl on every machine that checks files you receive, before anyone sends you one from a newer log.** A later capsulectl will start logs in a newer format (`mmr-profile-01`). This version checks files from those logs, and files whose parent log uses that format.

**What an older version says is wrong.** capsulectl v0.1.26 and earlier report such a file as `INVALID`, "This file was changed after it was locked", even when nobody changed it. If you see that, update capsulectl and check the file again before you conclude anything about it. If this version or a later one still says it, the file does not match what was locked.

**What stays the same.** Logs this version starts are in the older format, so older versions can still check files from them. `cll verify --proof` checks proofs from older logs only. Evidence Requests are asked and answered under `evidence-interop/0` to `/2`.

**Do not write to a newer log with this version.** If a later capsulectl started a log, keep using that later version for it.

For a file that uses the newer format, `checked_against.bundle_draft` names `draft-mih-zhang-agent-disclosure-bundle-05`, the draft that defines it. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))
