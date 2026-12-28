# Releasing capsulectl

How a capsulectl release is cut, approved, verified and shipped from this
repository. A release is the tag `capsulectl/vX.Y.Z` (for example
`capsulectl/v0.1.1`); the examples use `vX.Y.Z` for the version. capsulectl
releases are plain `vX.Y.Z` tags, never numbered as release candidates or other
pre-releases; the version check refuses any other tag. The tag runs
[`capsulectl-release.yml`](../../.github/workflows/capsulectl-release.yml),
which runs [`scripts/release-build.sh`](../scripts/release-build.sh). What each
release proves, and how an outsider checks it, is in
[RELEASE-TRANSPARENCY.md](RELEASE-TRANSPARENCY.md). This page does not repeat
either; it says what to do, and in which order.

The tag is also the Go module version of the `capsulectl/` module
(`github.com/action-state-group/capsule-evidence/capsulectl`), so one tag
serves `go install` and the binaries. The Go library packages release under
their own `go/v*` tags and the other packages under the tags in the
[repository RELEASING.md](../../RELEASING.md); a capsulectl release moves none
of them.

> **The plugins and skills a distribution installs ship from their own
> repository's release, built against a capsulectl release.** A plugin release
> pins a capsulectl tag in its `go.mod`; that repository's own release
> procedure governs it. This workflow builds the core only.

**Releases made before the move.** capsulectl was released from
`action-state-group/capsule-cli` (tags `vX.Y.Z`, the last one published there
before the move). Those releases stay published at that repository, unchanged,
and verify under that repository's workflow identity (RELEASE-TRANSPARENCY.md,
section 1). Releases from this repository are numbered on from them and carry
the new identity.

**Which release is the latest capsulectl.** The other packages of this
repository publish GitHub releases too, without the Latest mark; a capsulectl
release is published with it. The mark is what readers see and follows the last
release published, so an older version line released later takes it. An installer or a mirror picks the newest full (no hyphen)
published release whose tag starts `capsulectl/v`, by version order, and
downloads it by that full tag:

```sh
gh release list --repo action-state-group/capsule-evidence --limit 1000 --exclude-drafts --exclude-pre-releases --json tagName \
  --jq '[.[].tagName | select(startswith("capsulectl/v"))] | map(ltrimstr("capsulectl/v") | split(".") | map(tonumber)) | sort | last | "capsulectl/v" + join(".")'
```

## What ships

GitHub Releases is the install source: installs resolve the latest published
full release. A release is shipped when its tag is published on GitHub
Releases and the checks in step 4 pass.

| Part | Where it comes from | What is verified |
| --- | --- | --- |
| Binaries (linux/amd64, linux/arm64, darwin/arm64), `SHA256SUMS`, the attestation bundle, `THIRD_PARTY_LICENSES.txt` | the release workflow, on the tag | `SHA256SUMS`, the build attestation, the version each binary reports |
| Each plugin and its skill | the plugin repository's release whose `go.mod` requires this tag | its own `SHA256SUMS` and attestation; the plugin's handshake reports this tag as `core_version` |

## Before the tag

A. **Everything the tag must carry has merged.**
B. **CI on `main` is green**, in particular the `capsulectl-quality` and
   `capsulectl-test` jobs of `capsulectl CI` (the nightly race run included).
C. **The changelog entry is in the tagged commit.** Add the release's notes
   under the version heading in the pull request that becomes the tagged
   commit, and leave nothing for the release to carry that is not in it.
D. **The repository settings are applied and read back.** From the repository
   root, run `capsulectl/scripts/release-settings.sh --show`; only when what it
   shows differs, an admin runs `capsulectl/scripts/release-settings.sh --apply` (see
   [Repository settings](#repository-settings)) and confirms it ends with
   `applied and checked`; it is idempotent, so running it again before a release
   re-asserts and re-checks everything. GitHub creates a missing deployment
   environment on first use, with no reviewers, so a run in an environment that
   was never configured would publish without anyone's approval; the workflow
   also stops before building when its environment has no required reviewer.
   The first release from this repository is a plain `vX.Y.Z` release; the
   guard stops it before anything is built if the settings are not in place.

E. **The vulnerability scan passes on the commit to be tagged.** From
   `capsulectl/`, with that commit checked out, run `scripts/govulncheck.sh`.
   The release run scans again and stops before it builds, but by then the tag
   is already a Go module version.

## Who releases

**The release reviewers are Ethan Zhang (@ethanyzhang) and Steven Mih
(@StevenMih).** Either may cut a release. Steps marked "reviewer decision" are
taken only on a release reviewer's go.

**Every release run is approved in GitHub.** Pushing a tag starts
`capsulectl-release.yml`, which waits in a deployment environment until a
reviewer approves it. Nothing is built or published before that.

| Tag | Environment | Who may approve the run |
| --- | --- | --- |
| a full release (`capsulectl/v0.1.1`) | `capsulectl-release` | either reviewer, including whoever pushed the tag |

## The cut

1. **Tag** (reviewer decision). On a fresh `main`, fetch, fast-forward, and tag
   the merge commit that carries the changelog entry (step C).

   ```sh
   git fetch origin && git checkout main && git pull --ff-only
   git rev-parse HEAD      # the merge commit to tag: record it
   TAG=capsulectl/vX.Y.Z; COMMIT="$(git rev-parse HEAD)"
   python3 scripts/check_changelog_fold.py --releasing "$COMMIT" . \
     && capsulectl/scripts/check-release-version.sh "$TAG" \
     && git tag -a "$TAG" "$COMMIT" -m "capsulectl ${TAG#capsulectl/}" && git push origin "$TAG"
   ```

   Only admins can create a `capsulectl/v*` tag, and only admins can move or
   delete one (the tag rulesets under
   [Repository settings](#repository-settings)). Check the tag name and the
   commit before pushing, because the tag is also the Go module version: a Go
   user can fetch it the moment it exists, before the run is approved or built,
   and the run's approval gates the GitHub release and its binaries, not the
   module version. A wrong tag is not undone; the fix is the next version, and a
   `retract` in it if the wrong one must be withdrawn from `go` users.
2. **Approve the run** (reviewer decision). Open the run (Actions,
   `capsulectl release`, the run for the tag), check that its tag and commit
   are the ones recorded in step 1, and approve it under "Review deployments".
3. **Release CI is green.** It builds, checks the version each binary reports,
   attests the binaries, and publishes the release.
4. **Verify from the downloaded assets, not from the build.** In an empty
   directory:

   ```sh
   set -e
   V=vX.Y.Z; R=action-state-group/capsule-evidence; COMMIT="<the full commit recorded in step 1>"
   gh release download "capsulectl/$V" --repo "$R"
   sha256sum -c SHA256SUMS            # macOS: shasum -a 256 -c SHA256SUMS
   for f in capsulectl-"$V"-*-*; do
     gh attestation verify "$f" --bundle "capsulectl-$V.sigstore.json" --repo "$R" \
       --signer-workflow "$R/.github/workflows/capsulectl-release.yml" \
       --source-ref "refs/tags/capsulectl/$V" --source-digest "$COMMIT"
   done
   ```

   Record the tag, its commit, each binary's SHA-256 and the attestation
   bundle's. Mirrors compare against these values, not against a build.
5. **Publish the reviewed release notes.** When the release cannot be undone
   on an existing store, its upgrade note opens the notes: it is what a reader
   must act on before installing. A fix that changes what verification accepts
   or what a record discloses comes next. Then come behaviour and wire changes,
   migration, what is new, fixes, dependencies, and the verify commands. The
   notes are reviewed before they are published.

## After the tag

6. **Release each plugin against this tag** (in its own repository: bump
   `go.mod` to the tag, merge, tag). Publish each release's `.sha256` files
   with it, unregenerated, so anything that mirrors it can compare them byte
   for byte.
7. **Confirm the release on GitHub Releases.** A full release is marked
   Latest, and the command under "Which release is the latest capsulectl"
   above names it unless a higher version is already published.
   Each plugin release is published and verified as step 4 does. Leave every older
   file untouched; a published version is frozen.
8. **A website's install page follows; it does not gate the release.** It
   follows the latest release, with checksums from each release's `SHA256SUMS`.
   If it and GitHub Releases ever differ, GitHub Releases is right.

**Acceptance is a fresh install on a clean machine,** running a real check
end to end against the new release. It is a release reviewer's own run, not a
fixture. If a previous release left profiles in an older layout, confirm such
a profile does not block the install.

## When it goes wrong

- **The release run's vulnerability scan failed.** It builds and publishes
  nothing. If the scan could not run (the vulnerability database at
  `vuln.go.dev` was unreachable), re-run the job once it is back. If it found a
  reachable vulnerability, the tag gets no binaries: raise the toolchain or the
  dependency on `main` and cut the next version. An advisory with no fix yet
  holds releases until there is one, or until the code no longer reaches it.
- **Release CI failed after the tag was pushed, or a run was rejected.** Fix it
  on `main` and cut the next version. A pushed tag cannot be moved or deleted.
- **A release workflow was re-run.** A published release cannot change, so a
  re-run fails at the publish step; only a draft left by a run that died
  mid-upload is finished. Cut the next version instead.

## Repository settings

The approval rule, the tag protection and immutable releases are repository
settings. A repository admin applies the first two with
[`scripts/release-settings.sh`](../scripts/release-settings.sh): run it with no
argument to print what it would set, `--apply` to set it, and `--show` to print
what GitHub holds. It sets, and touches nothing else:

- **One deployment environment,** `capsulectl-release`, with both release
  reviewers as required reviewers, no admin bypass, accepting only tags matching
  `capsulectl/v*`. Prevent self-review is off, so whoever pushed the tag may
  approve the run.
- **One tag ruleset on `refs/tags/capsulectl/v*`,** active: only admins may
  create a capsulectl release tag.

Two settings it relies on are held by the repository already, and the script
reads both back and fails when either is missing: the `release tags` ruleset
(only admins may update or delete a tag, on every tag) and immutable releases
(once a release is published, nobody can replace or remove its assets; installs
rely on this).

A core built with `go install` reports a development version, not the release
version, so it does not take part in the plugin `core_version` check; the
prebuilt binaries of a release do. A plugin built against a release sets
`CLIVersion` to the bare version (`vX.Y.Z`) with `-ldflags "-X
github.com/action-state-group/capsule-evidence/capsulectl/cli.CLIVersion=vX.Y.Z"`
in its own release build.

Each release reviewer watches the repository for releases (Watch, Custom,
Releases), so GitHub tells them about every release published; that is how a
release nobody meant gets noticed.

Every Action in `capsulectl-release.yml` is pinned by full commit SHA; keep it
so when you bump one.
