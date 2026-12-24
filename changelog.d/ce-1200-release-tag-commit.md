### Fixed (capsulectl): `plugin install --release` no longer needs GitHub's API

The commit a release tag points at is now read from the repository's git refs on github.com, the host the release files come from. api.github.com allows an address 60 unsigned requests an hour, so an install from a shared address could stop with `answered 403`. An annotated tag still resolves to its commit, and a tag that is not listed still refuses the install.
