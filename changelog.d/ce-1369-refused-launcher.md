### Fixed (capsulectl): `presentation build` names a plugin launcher it left out

A launcher that failed its start-up check (too slow on a busy computer, or broken) was left out of the page without a word. `DiscoverPresentations` now returns it as a refusal with reason `launcher_refused`, which `presentation build` and `list` print under `plugins_refused`. The page builder is the presentation plugin, so this reaches users with a plugin built on a capsulectl that has the change. ([#1369](https://github.com/action-state-group/capsule-evidence/issues/1369))
