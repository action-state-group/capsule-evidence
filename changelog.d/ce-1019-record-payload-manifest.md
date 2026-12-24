### Added (go/store): a manifest can list `record_payload/1`

`ManifestOptions.RecordPayload` lists the `record_payload/1` derivation in a book's manifest. Set it on a host that opens payloads (`RespondOptions.OpenPayloads`): the book cannot know that on its own. `MCPOptions.OpenPayloads` and `A2AOptions.OpenPayloads` open payloads over those two carriages, and a server whose manifest lists the derivation without them is refused. The derivation, the kinds of its material and its test vectors now come from agent-action-capsule. ([#1019](https://github.com/action-state-group/capsule-evidence/issues/1019))

### Changed (go/store): a manifest that lists `http` names its request URL

`ManifestOptions.RequestURL` is the absolute `http` or `https` URL a requester sends its requests to. `evidence-interop/3` requires it in a manifest that lists `http`, so `Book.Manifest`, `Book.MCP` and `Book.A2A` refuse options that list `BindingHTTP` without it. **To migrate:** set it to the address your host is reached at. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))
