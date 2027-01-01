### Changed (python): a record says only what was stated

- **Breaking:** `seal_request`, `seal_action`, `seal_bilateral` and `seal_ghost` refuse an `extra_compute` member named for one they write, such as `action_digest` or `role`, instead of letting it replace theirs (#1457).
