### Fixed (python): a refused float's path names one field

`{"a.b": 1.5}` and `{"a": {"b": 1.5}}` were both reported as `a.b`, and an empty key as an empty path. A key that is empty or holds `.`, `[` or `]` is now bracket-quoted (`["a.b"]`). ([#1285](https://github.com/action-state-group/capsule-evidence/issues/1285))
