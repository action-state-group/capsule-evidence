### Fixed (go): a compute_attestation member name may hold a hyphen

`Build` refused `x-judgment-v1`. A hyphen is now allowed between characters of a name's segment; a leading, trailing or doubled one is still refused, and top-level extension names are unchanged. ([#1188](https://github.com/action-state-group/capsule-evidence/issues/1188))
