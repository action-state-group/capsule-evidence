### Changed (Python): the caller says whether an action can be undone

- **Break:** `seal()` refuses an `effect` without `irreversibility_class`: only the caller knows whether its action can be undone. Give `two_way`, `one_way_recoverable`, `one_way_consequential` or `one_way_terminal`, or `None` if you do not know. With `None` the record does not state a class. Records already written verify as before.

  Before: `seal(..., effect={"type": "write_order", "status": "dispatched"})`

  After: `seal(..., effect={"type": "write_order", "status": "dispatched", "irreversibility_class": "two_way"})`
- **Break:** `builder.build_capsule` refuses an effect without `irreversibility_class`, unless you pass `irreversibility_not_stated=True`. It also refuses a `ConstraintRecord` without `blocking=True` or `blocking=False`, which says whether a failed check stops the action.

  Before: `ConstraintRecord(id="spend_cap", result="fail")`

  After: `ConstraintRecord(id="spend_cap", result="fail", blocking=True)`
- The framework adapters, `gate.gate_and_emit`, the `bilateral` calls and the MCP server's `capsule_record` still seal when no class is given: the record does not state one, and a warning names the action once per process. Give an adapter its tools' classes with `irreversibility_classes`; `None` there means you do not know, without a warning.
- `approval.seal_approval` carries the `irreversibility_class` of the action it approves, when that record states one.
- `produce.Effect` takes `irreversibility_class=None` if you do not know the class; the Capsule is then sealed without it.
