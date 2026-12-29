### Fixed: a person's rejection is not pending

- `list_pending` no longer lists a record in which a person rejected the action; a block by policy stays listed (#210).
- A requester records a signed refusal whose unsigned `detail` cannot be read, and the record names it under `unread` (#1220).
