### Changed (Python): each witness line of `status` follows the grade

A witness line says `confirmed` when that witness's receipt covers the latest checkpoint under a key you supplied, as the grade does, and `NOT confirmed` with the reason otherwise. `status` fetches no witness key; `--offline` and `CAPSULE_WITNESS=off` skip only the witness identity read, so the lines `not re-checked` and `valid under its own key only` are gone.
