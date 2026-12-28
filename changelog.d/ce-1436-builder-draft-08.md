### Changed (Python): `build_capsule` follows draft -08 in three places

- `spec_version` is always `draft-mih-scitt-agent-action-capsule-05`; another value is warned about and ignored.
- `time_rung: "witnessed"` without a `corroborates_source_time` reference is built as `self_attested`, with a warning.
- With `tool_name` set, the default chain relation is `follows`, not the legacy `sequence`.

Nothing is newly refused. ([#1436](https://github.com/action-state-group/capsule-evidence/issues/1436))
