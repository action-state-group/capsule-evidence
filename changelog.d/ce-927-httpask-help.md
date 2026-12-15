### Fixed (capsulectl): `http poll --wait` and `--not-before` help now name both limits

The help said `--wait` never reads before the Retry-After time and then takes the final read after the window closes, and did not say that any status other than 204 ends the run. The code cuts a Retry-After or `--not-before` past the window to one second after it, and stops at `--max-retries` with the window still open, leaving the final read to the caller. Only the flag help changes; the behavior was already right. ([#927](https://github.com/action-state-group/capsule-evidence/issues/927))
