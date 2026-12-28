### Fixed (python): a failed gate check is recorded with what happened to the call

`@emitter.tool(constraints=[...])` of the MCP adapter checks after the tool has run. It does not prevent the call; it records which checks failed. A limit set there does not stop a payment. The record of a call whose check failed now says that the call ran: verdict `executed`, effect `dispatched`, decision `reject`, and the failed check in `gate_checks`. It is sealed before `on_block` is called, and also before `GateBlockedError` is raised.

`gate_and_emit` takes `ran`. **If you call it before acting, pass `ran=False`**: a failed check is then sealed as `blocked` with effect `planned`, and a passed one as a plan, not as `executed`. Left out, the action is taken to have run, and the first failed check warns once per process.
