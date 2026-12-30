### Added (Go): say that the irreversibility class is not known

- `emit.IrreversibilityNotStated`: set `Effect.IrreversibilityClass` to it if you do not know whether the action can be undone. The Capsule is then sealed without `irreversibility_class`. An empty class is still refused.
