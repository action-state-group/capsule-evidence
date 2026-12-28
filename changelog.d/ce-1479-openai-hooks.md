### Changed (python): the OpenAI Agents hooks no longer write `confirmed` for a tool that raised

`OpenAIAgentsCapsuleHooks` recorded a tool that raised, or that ran into its timeout, as `executed` with effect `confirmed`. It now records it as `errored` with effect `dispatched`: the call went out; whether it took effect is not known. **Records already written by the hooks can say `confirmed` for a tool that raised or timed out**; their `verdict_note` says that they record a return, not a success. New records do not carry `verdict_note`.

**With tracing disabled, every call that returns from a tool with its own `failure_error_function` now reads `dispatched`**, marked `openai_outcome_unknown`: the SDK gives the hook that function's text in place of the exception, so the listener cannot tell a raise from a result. The call went out; whether it took effect is not known. With the SDK's default error text a raise is recognised and reads `errored`, `dispatched`, and a result keeps `confirmed`; with `failure_error_function=None` the exception reaches the caller.

**A call that took as long as its tool's `timeout`** and did not return the SDK's default timeout text gets the same mark from the hooks, even if it finished.

`OpenAIAgentsCapsuleProcessor` records the SDK's default timeout text as `errored` with effect `dispatched`; before, `confirmed`. It cannot see other timeouts by itself. With the hooks in the same process it takes from them what they could not confirm, so the two records of a call no longer disagree on a timeout. Where tools have a timeout, run both (#1479).
