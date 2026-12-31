### Fixed: `verify` says in its first line when a witness check failed

When a plugin reports a witness proof that does not verify (`witnessed.status` `failed`), the line now adds "The witness check failed. The verdict does not depend on it." The verdict and exit code are unchanged. ([#1648](https://github.com/action-state-group/capsule-evidence/issues/1648))
