### Added (go/store): a manifest can list `record_payload/1`

`ManifestOptions.RecordPayload` lists the `record_payload/1` derivation in a book's manifest. Set it on a host that opens payloads (`RespondOptions.OpenPayloads`): the book cannot know that on its own. The derivation, the kinds of its material and its test vectors now come from agent-action-capsule. ([#1019](https://github.com/action-state-group/capsule-evidence/issues/1019))
