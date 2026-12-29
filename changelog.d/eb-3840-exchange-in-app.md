### Fixed (share one action): a chat with its own sign-in can answer (#1519)

- The starter page again lets a chat that signs its user in inside its own process answer by repeating the request: the pasted edit returns before the action, and a test shows the action does not run.
- While `exchange start` waits, the pasted edit refuses to act in a process that lacks the set-up, so a repeated request cannot run the action a second time.
- The page says the app keeps its own sign-in and agent IDs, and that the record replaces nothing.
