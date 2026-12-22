# capsule-emit-artifact has moved to capsule-evidence-artifact

This crate was renamed. Depend on the new one:

```toml
capsule-evidence-artifact = "0.0.7"
```

and use `capsule_evidence_artifact` instead of `capsule_emit_artifact`. This final release of
`capsule-emit-artifact` re-exports `capsule-evidence-artifact` (and forwards its `sqlite`, `mysql` and
`postgres` features), so existing paths keep resolving while you switch.

Source: <https://github.com/action-state-group/capsule-evidence>
