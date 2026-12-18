### Fixed (capsulectl): `profile update --help` no longer lists `--name`

`profile update` selects the profile with `--profile NAME` and does not read `--name`, but its help listed `--name` as "New profile name". The flag is now hidden on `update` (it is still accepted and ignored, as before) and stays on `profile create`, where it names the new profile. ([#1013](https://github.com/action-state-group/capsule-evidence/issues/1013))
