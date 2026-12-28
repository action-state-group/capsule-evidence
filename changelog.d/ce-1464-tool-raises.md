### Changed (python): a call that raised is recorded as `dispatched`, and four adapters no longer lose it

**Breaking for a reader that looks for `failed`.** When a tool raises, the adapters for LangChain, CrewAI, Agno, OpenAI Agents, Microsoft Agent Framework, Strands, LlamaIndex, LiteLLM, NeMo Guardrails and Inspect, and ADK's `emit_errored`, now write the effect status `dispatched`: the call went out; whether it took effect is not known. 0.28.0 and 0.29.x wrote `failed` for an exception, which says that the outcome is known. Records already written keep what they say. The verdict stays `errored` and the derived effect mode stays `dispatched_unconfirmed`. Only the agentgateway adapter still writes `failed`, for a result with `isError: true`, the tool's own report. An error object there is now `dispatched`; agentgateway v1.5.0 and v1.8.1 send none to the adapter.

**A tool that raises now leaves a record** (#1464) with the MCP decorator (also used for Goose), the Dapr Agents decorator, the CrewAI tool wrapper and `LangChainCapsuleEmitter`. Before, it left none. The record has verdict `errored`, effect `dispatched`, the input as it was before the call, the checks that passed when `constraints` are used, and only the exception's type as output. A cancelled async call is recorded the same way; with LangChain only from langchain-core 1.7.5, because an older one does not tell its callbacks of a cancelled call, and `LangChainCapsuleEmitter` then leaves no record. The caller gets the same exception; a record that cannot be sealed is a warning. A read that `seal_reads=False` leaves out stays out, and `KeyboardInterrupt` and `SystemExit` are not recorded.

**The CrewAI tool wrapper** awaits an async tool and records its result; before, it recorded the coroutine at the call. A call with both positional and keyword arguments records all of them by name; before, the positional ones were left out. Other calls keep their recorded input. The Agno listener records a cancelled call too.

**A call that never reached the tool is not recorded as one that went out.**

- Arguments that do not fit the tool leave no record in the four adapters above. For a builtin without a signature, such as `max`, Python does not show that; its call is recorded as `errored`. The LangChain listener keeps only the `planned` record for arguments that LangChain refused.
- The LlamaIndex and Strands listeners keep only the `planned` record for a tool that does not exist. Before, a second record said `errored`.
- The OpenAI Agents listener records a call whose approval was rejected as `blocked` with effect `planned`, marked `openai_approval_rejected`; the SDK reports it for later calls under a standing rejection (`always_reject=True`). Before, it wrote `errored` with effect `failed`; records already written still say so.

**The OpenAI Agents processor no longer writes `confirmed` for a call that did not run.** Records already written by it can say `confirmed` for a call that waited for approval, or that was refused.

- A span that closed with no output and no error is now `dispatched`, marked `openai_span_no_output`: the listener cannot tell whether the call went out. With openai-agents 0.30 or newer a tool that ran and returned nothing stays `confirmed`. **With an older version such a tool now reads `dispatched`**, and so does every call when sensitive data is off.
- A call that a tool input guardrail turned down is `blocked` with effect `planned`, marked `openai_input_guardrail` (openai-agents 0.29 or newer).
- Outcomes carry the model's call id as `openai_tool_call_id` (openai-agents 0.27 or newer), and `capsule-evidence ledger view` points from a record that could not tell to a later one with the same call id, operator, developer and tool.

**Four more adapters no longer count a call that did not run as done.** Records already written by them can say so.

- ADK: a call that waits for a confirmation keeps the verdict `executed` and now has the effect `dispatched`, marked `adk_outcome: "awaiting_confirmation"`; before, nothing told it from a call that was done. A refused one gets a second record, `blocked` with effect `planned`. After a yes, the tool's result is recorded; before, it was left out.
- Microsoft Agent Framework: a call that came back without a result, because another middleware skipped the tool, is `dispatched`, marked `agent_framework_no_result`; before, `confirmed`.
- Agno: a call that came back without a result is `dispatched`, marked `agno_no_result`, when another hook stands between the listener and the tool and may have skipped it; before, `confirmed`. With the listener's hook last, a tool that returned nothing stays `confirmed`.
- agentgateway: a result body that is empty or cannot be read is `dispatched`, marked `ext.agentgateway.result_unreadable`; before, `confirmed`.

`capsule-evidence ledger view` explains `dispatched_unconfirmed` in a line under the table when a row shows it.
