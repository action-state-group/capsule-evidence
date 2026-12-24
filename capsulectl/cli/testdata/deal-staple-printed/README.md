# The printed form of `deal standard-history staple`

`staple-card.json` and `staple-standard.json` have the shape that
`capsulectl deal standard-history staple` printed for `history_card/1` and
`standard_history/1` (evidencebook-deal main daf15e9), which
`verify --history` reads as printed (capsule-cli#551). The request and reply in
them are the `history_card/1` and `standard_history/1` cases of
`../staple-v0/vectors.json`, unchanged, under `evidence-interop/3`; `deal` no
longer staples these two kinds. Test keys only.
