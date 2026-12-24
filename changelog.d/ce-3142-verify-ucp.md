### capsulectl `verify ucp-checkout`: a buyer's check before payment (actionstate#3142)

`capsulectl verify ucp-checkout` checks a UCP checkout that is waiting for payment against the
seller's business profile and the records already fetched, offline, and answers `valid` (exit 0),
`not_valid` (exit 9) or `could_not_tell` (exit 10). `capsule-adapt` exits 0 also when records or
keys are missing; this command does not. In Go: `ucp.Judge`.
