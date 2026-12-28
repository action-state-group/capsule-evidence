### Fixed (python): a tool that changes its argument no longer changes the recorded input

The adapters below took the tool's input for the record after the tool had run. When a tool changed an argument in place, such as adding a line to an order, the record's input digest was of the changed argument. It is now of the argument as it was before the call ([#1466](https://github.com/action-state-group/capsule-evidence/issues/1466)). Calls whose tool leaves its arguments alone keep the same digest.

- **MCP** without `constraints` (with them it was right since 0.29.0), **Dapr Agents**, the **CrewAI** tool wrapper and **`LangChainCapsuleEmitter`**: nothing to change in your code.
- **Google ADK:** wire `before_tool_callback=emitter.before_tool_callback` or `emitter.guard(...)` beside `after_tool_callback`, after any callback of yours that changes the arguments; the event tap needs nothing. With `after_tool_callback` alone the record is as before.
- **What is copied:** dicts, lists, tuples and Pydantic models. An argument that cannot be copied, or another object such as a set, is taken as the tool left it, as before, and the record can still fail then. The tool runs either way.
- **An iterator in a Pydantic model** (a field such as `items: Iterable[int]`) reaches the tool unread. In 0.29.0, `constraints` on an MCP tool used it up, and the tool found it empty.

### Fixed (python): a call the ADK guard refused is not also recorded as executed

ADK hands a refusal to the after-callback and the event stream as if it were the tool's answer. With either wired beside `emitter.guard(...)`, `emit_blocked` or `emit_denied`, the refused call got its `blocked` or `denied` record and an `executed` one. It now gets the refusal's record only, except on the event tap for a call without a `function_call_id`, which the tap cannot recognise: use the callbacks there ([#1470](https://github.com/action-state-group/capsule-evidence/issues/1470)). If your own code approves a refused call later under the same id, run it past `guard` or `before_tool_callback` again, so that the run is recorded.
