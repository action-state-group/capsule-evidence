### Fixed (examples): the A2A payment example runs again, and no longer claims to anchor

`examples/a2a-ap2/run_example.py` called `wait_receipt`, which `seal()`'s result does not have, and crashed. Its README said both capsules were anchored to a live transparency log; nothing is sent by default. CI now runs the example. ([#1269](https://github.com/action-state-group/capsule-evidence/issues/1269))
