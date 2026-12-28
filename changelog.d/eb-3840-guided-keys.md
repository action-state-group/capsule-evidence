### Fixed (capsulectl): the guided set-up ends in a profile that can record (#1471)

- `profile create --interactive` for a local directory asks for a signing key file: name one, or press Enter and new keys are made beside the profile (mode 0600, never over an existing file). The checkpoint key is made the same way.
- A wrong answer is asked again, and the earlier answers are kept. The records directory is saved by its full path.
- The example in `profile create --help` goes on to show and verify, and says to keep the `.seed` files private.
