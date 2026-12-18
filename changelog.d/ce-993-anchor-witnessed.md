### Added (docs): design note on why a cll-binding witness Receipt cannot pass History `anchor_witnessed`

`docs/design/history-anchor-witnessed.md` traces the spec text (interop profile v1 §6.2.2), the producer and the reader for `anchor_witnessed`, and recommends keeping the check, documenting that a cll-binding witness does not witness a History anchor, and giving the public witness a registration whose leaf is the anchor. ([#993](https://github.com/action-state-group/capsule-evidence/issues/993))
