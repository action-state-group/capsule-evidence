# capsule-emit has moved to capsule-evidence

This package was renamed. Install the new one:

```bash
pip install capsule-evidence
```

and import `capsule_evidence` instead of `capsule_emit`. This final release of `capsule-emit`
depends on `capsule-evidence` and forwards `import capsule_emit` (and its submodules) to
`capsule_evidence`, with a `DeprecationWarning`, so existing code keeps working while you switch.

Source: <https://github.com/action-state-group/capsule-evidence>
