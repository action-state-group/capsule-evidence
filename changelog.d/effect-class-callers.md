### Added (Python): say whether an action can be undone

- `gate.gate_and_emit`, `bilateral.seal_request`, `seal_action`, `seal_bilateral` and `seal_ghost`, and the MCP server's `capsule_record` tool take `irreversibility_class`, such as `"two_way"` or `"one_way_consequential"`, and write it to the record's effect. Left out, the record is the same as before.
