### Fixed (capsulectl): a SCRAPI receipt is checked against the statement as registered

The check hashed the checkpoint statement as held, while the service registers it with its unprotected header emptied, so a valid receipt for a checkpoint carrying anything in that header was refused. ([#1194](https://github.com/action-state-group/capsule-evidence/issues/1194))
