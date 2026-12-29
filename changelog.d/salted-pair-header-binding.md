### Changed (go): a marked `agent_input_digest` commits no record header

A capsule that marks `agent_input_commitment` no longer binds a header by that digest, and a disclosed value under such a record is not read as its header. A record that carries its header inline reads as before.
