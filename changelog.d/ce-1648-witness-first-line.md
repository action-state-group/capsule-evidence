### Fixed: `verify` says in its first line when a witness check failed

When a plugin reports a witness proof that does not verify (`witnessed.status` `failed`), the line now adds "But the witness's proof for it doesn't check, so only its signer vouches for when it was recorded." The verdict and exit code are unchanged. ([#1648](https://github.com/action-state-group/capsule-evidence/issues/1648))
