### Added (release): final notice release of PyPI `capsule-emit-store` under its old name (#538)

`capsule-emit-store` froze at 0.0.3, still described as the old product and requiring the old `capsule-emit`. `python-capsule-emit-store/` (0.0.4) depends on `capsule-evidence-store` and forwards `capsule_emit_store` imports to `capsule_evidence_store` with a `DeprecationWarning`. It releases on the new tag prefix `python-moved-store/v*` through `publish-python-store.yml` (`RELEASING.md`), after the PyPI trusted publisher for `capsule-emit-store` is back.
