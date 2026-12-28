<!-- changelog: python/CHANGELOG.md -->
### Fixed (python): every committed digest is plain JCS of the value

A payload holding a value JSON has no type for (a tuple, a date, an object) and a salted digest (`salt_digests=True`) now hash the RFC 8785 bytes of the value, as an unsalted digest of a plain payload does. Before, the first hashed `json.dumps` text, which differs for non-ASCII strings, and the second dropped nulls and empty containers. Digests already sealed do not change. A salted digest over a value with nulls or empty containers differs from the one earlier versions wrote; recompute an old one with the version that wrote it. A value with an integer beyond 2^53 or a broken surrogate is refused, also beside a value JSON has no type for.

The MCP toolset manifest file now holds the bytes `toolset_digest` is over. It differs only for a tool schema with nulls or empty containers, where the old file did not hash to the digest; the digest itself does not change, and the old file is replaced on the next capture of that toolset. A confirmed effect whose only salted digest is `response_digest` now stores `digest_salt`; records already sealed that way cannot be recomputed.
