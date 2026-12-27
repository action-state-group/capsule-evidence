### Fixed (capsulectl): `verify --bundle` does not call an unallowed receipt algorithm a changed file

A Bundle that fails only because a witness receipt uses an algorithm the format does not allow said "This file was changed after it was locked." It now says the receipt is of a kind the format does not allow. The verdict, the finding `witness_receipt_invalid` and the exit code are unchanged. ([#1323](https://github.com/action-state-group/capsule-evidence/issues/1323))
