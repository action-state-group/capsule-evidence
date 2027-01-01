### Changed (capsulectl, Dapr): no irreversibility class that is not known

- `capsulectl hook` and `capsulectl import atif` no longer write `irreversibility_class`: neither a hook nor an ATIF file says whether an action can be undone. They wrote `one_way_consequential` for every tool before. Records already written stay valid, and importing the same file again still adds nothing.
- The Dapr adapter leaves `irreversibility_class` out unless you set `Config.IrreversibilityClass`. `DefaultIrreversibilityClass` is now `emit.IrreversibilityNotStated`; it was `one_way_consequential`.
- The Dapr adapter takes `capsule-evidence/go` v0.21.1; it took v0.19.0.
