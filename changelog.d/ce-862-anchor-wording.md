### Changed (go/store, Rust and Python stores): the anchor refusal says what an authenticated anchor takes

A bundle diff refused with "anchor is not authenticated" now adds that it takes a verified checkpoint and passing interval coverage, and that a producer's selection of records is not enough. A subject bundle, which refuses a selection earlier on interval coverage, adds that its checkpoint did not verify. The Go and Rust doc comments of `AnchorAuthenticated` say the same. No behaviour changes. ([#862](https://github.com/action-state-group/capsule-evidence/issues/862))
