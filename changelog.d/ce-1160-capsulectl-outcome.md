### Fixed (capsulectl): a wait that ended after a reply failed verification is no longer reported as no reply

When a reply does not verify and the waiting window then ends, `request --absent-until` writes a record that says `reply_failed_verification`. It now prints that outcome instead of `recorded_absence`. ([#1160](https://github.com/action-state-group/capsule-evidence/issues/1160))
