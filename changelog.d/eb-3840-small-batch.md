### Changed (python): a refused ADK call says that nothing went out (#1485)

- `emit_blocked` and `emit_denied` of the ADK listener now write effect `planned`, typed by the tool's declared effect type or its name, as the other listeners do. Older records keep what they say.

### Fixed: small documentation and help gaps (#1078, #978, #1438, #939)

- `capsulectl verify --history` help states that a `{history, request, reply}` file's messages are `{media_type, octets_text}` objects, and that a printed staple is given unchanged.
- The changelog's `ledger import` sentences say when a checkpoint chain continues or is refused, and name the library in the 0.19.0 note.
