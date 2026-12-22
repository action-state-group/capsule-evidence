# capsule-emit has moved to capsule-evidence

This crate was renamed. Depend on the new one:

```toml
capsule-evidence = "0.0.19"
```

and use `capsule_evidence` instead of `capsule_emit`. This final release of `capsule-emit` re-exports
`capsule-evidence` (and forwards its `sqlite`, `mysql` and `postgres` features), so existing paths keep
resolving while you switch.

Source: <https://github.com/action-state-group/capsule-evidence>
