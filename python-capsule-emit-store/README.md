# capsule-emit-store has moved to capsule-evidence-store

This package was renamed. Install the new one:

```bash
pip install capsule-evidence-store
```

and import `capsule_evidence_store` instead of `capsule_emit_store`. This final release of
`capsule-emit-store` depends on `capsule-evidence-store` and forwards `import capsule_emit_store` (and its
submodules) to `capsule_evidence_store`, with a `DeprecationWarning`, so existing code keeps working while
you switch.

Source: <https://github.com/action-state-group/capsule-evidence>
