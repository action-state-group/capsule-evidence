<!-- SPDX-License-Identifier: Apache-2.0 -->
# Releasing

The Python, Python store, TypeScript and Rust packages release the same way (the old-name notice packages in the last four rows below too). A release is a
merged version bump: you choose the bump, review it as a pull request, and
merging it tags and publishes. The packages are listed in
[`.github/releases.json`](.github/releases.json), which
[`.github/release.py`](.github/release.py) reads.

| Package | Manifest | Tag | Publisher | Environment |
|---|---|---|---|---|
| `python` | `python/pyproject.toml` | `python/v<version>` | `publish-python.yml` | `pypi` (tag rule `python/v*`) |
| `python-store` | `python-store/pyproject.toml` | `python-store/v<version>` | `publish-python-store.yml` | `pypi` (tag rule `python-store/v*`) |
| `ts` | `ts/package.json` and `ts/package-lock.json` | `ts/v<version>` | `publish-ts.yml` | `npm` (tag rule `ts/v*`) |
| `crates/capsule-emit` | `rust/capsule-emit/Cargo.toml` and `rust/Cargo.lock` | `crates/capsule-emit-v<version>` | `publish-rust.yml` | `crates-io` (tag rule `crates/*-v*`) |
| `crates/capsule-emit-artifact` | `rust/capsule-emit-artifact/Cargo.toml` and `rust/Cargo.lock` | `crates/capsule-emit-artifact-v<version>` | `publish-rust.yml` | `crates-io` (tag rule `crates/*-v*`) |
| `crates/capsule-emit-store` | `rust/capsule-emit-store/Cargo.toml` and `rust/Cargo.lock` | `crates/capsule-emit-store-v<version>` | `publish-rust.yml` | `crates-io` (tag rule `crates/*-v*`) |
| `python-moved` | `python-capsule-emit/pyproject.toml` | `python-moved/v<version>` | `publish-python.yml` | `pypi` (tag rule `python-moved/v*`) |
| `ts-moved` | `ts-capsule-emit/package.json` and `ts-capsule-emit/package-lock.json` | `ts-moved/v<version>` | `publish-ts.yml` | `npm` (tag rule `ts-moved/v*`) |
| `crates/moved-capsule-emit` | `rust-capsule-emit/capsule-emit/Cargo.toml` and `rust-capsule-emit/Cargo.lock` | `crates/moved-capsule-emit-v<version>` | `publish-rust.yml` | `crates-io` (tag rule `crates/*-v*`) |
| `crates/moved-capsule-emit-artifact` | `rust-capsule-emit/capsule-emit-artifact/Cargo.toml` and `rust-capsule-emit/Cargo.lock` | `crates/moved-capsule-emit-artifact-v<version>` | `publish-rust.yml` | `crates-io` (tag rule `crates/*-v*`) |
| `python-moved-store` | `python-capsule-emit-store/pyproject.toml` | `python-moved-store/v<version>` | `publish-python-store.yml` | `pypi` (tag rule `python-moved-store/v*`) |

The last five rows are the final notice releases of the old package names (PyPI `capsule-emit` and `capsule-emit-store`, npm
`@action-state-group/capsule-emit`, crates `capsule-emit` and `capsule-emit-artifact`; #538, #1072). Each
re-exports its renamed successor and says where it moved, so old pins keep working. They release once: do
not bump them again unless the successor's names change. Their publishers need the settings the table
names: the `pypi` and `npm` environments accept the `python-moved/v*`, `python-moved-store/v*` and `ts-moved/v*` tags, and crates.io
lists `publish-rust.yml` and the `crates-io` environment as the trusted publisher of `capsule-emit` and
`capsule-emit-artifact`, and PyPI lists `publish-python-store.yml` and the `pypi` environment as the trusted publisher of `capsule-emit-store`. Merging the PR that
registers a new row tags and dispatches it at once, so that merge waits until those settings are in place. Until those are set the publisher run fails after the tag exists; set them and
re-run the failed run.

The prefix is only on the Git tag. The registry version stays plain (`0.9.1`).

## Cutting a release

1. **Prepare.** Run [Release · Prepare](https://github.com/action-state-group/capsule-evidence/actions/workflows/prepare-release.yml)
   on `main`, choosing the package and `patch`, `minor` or `major`. It raises
   the version from the current one, commits the bump with a sign-off, and
   pushes `release/<package>-v<version>` (slashes in the package name become
   dashes, e.g. `release/crates-capsule-emit-v0.0.15`).
   Every `changelog.d` fragment a release ships must be in `CHANGELOG.md` under that release
   (the fragment stays in the tree): `python scripts/check_changelog_fold.py` fails on a
   released fragment whose first line (its `###` heading) is not a line of `CHANGELOG.md`.
   `scripts/check.sh` and the Changelog fold workflow (on pull requests, `main` and nightly)
   run it. A pull request that changes a package version fails there while any
   fragment in it is unfolded, and Release · Tag refuses to tag such a commit
   (`check_changelog_fold.py --releasing`).
2. **Review.** Open the pull request from the link in the run summary. Open it
   yourself: a pull request opened by the workflow would not start CI. Add the
   CHANGELOG entry on the same branch if it is not in yet (the package's own
   `changelog` file in `.github/releases.json`; a crate keeps `rust/<crate>/CHANGELOG.md`).
   Pull requests run only the fast checks, and these workflows run nightly and
   on `main`, after the tag is cut on the merge. So before merging, run each
   on the release branch with
   `gh workflow run <file> --ref <the release branch>`: Producer
   interoperability (`producer-interop.yml`), Clean-room install
   (`clean-room-install.yml`), Artifact store interlock
   (`artifact-interlock.yml`), TypeScript CI (`ts.yml`, for Node 22) and
   Rust CI (`rust.yml`, for macOS). Merge only when all pass on the branch's
   current head; run them again after any push to the branch, including an
   update from `main`.
3. **Merge.** [Release · Tag](https://github.com/action-state-group/capsule-evidence/actions/workflows/tag-release.yml)
   runs on the merge. For each package whose version changed it creates the
   tag and GitHub Release on the merge commit and dispatches the package's
   publisher on that tag. No release here is marked Latest, the capsulectl
   one included: several packages release from this repository. A crate's
   release is titled with the crate's name and version.
4. **Publish.** The publisher checks that the tag is the package's prefix plus
   its manifest version and that the commit is on `main`, then uploads through
   OIDC trusted publishing from its environment. Confirm the run and the new
   version on the registry.

Bumping a version by hand in any pull request releases it the same way when it
merges, so run the same workflows on its branch and merge only when they pass
on the branch's current head; run them again after any push to the branch,
including an update from `main`.

TypeScript versions up to 0.3.0 were published from the former
capsule-emit-ts repository and have no commit here. `publish-ts.yml` refuses
any version npm already has, so every TypeScript release is a new version.

If a publish fails after the tag exists:

- **A transient or configuration failure** (registry outage, trusted publisher
  or environment settings): fix it and re-run the failed publisher run. If npm
  or crates.io already accepted the version, the re-run stops there: the
  version is released.
- **A defect in the code or the workflow:** a re-run uses the tagged commit
  again, so a fix merged to `main` does not reach it. Release the fix as a new
  version.
- **Release · Tag failed before dispatching** (no publisher run exists): re-run
  the Release · Tag run. It accepts a tag and GitHub Release it already created on
  the same commit and dispatches the publisher again.
- **Release · Tag refused an unfolded fragment:** no release was created, and a
  re-run reads the same commit. Fold the fragment on `main`, then release the
  package again as a new version.
- **Release · Tag failed on a `changelog` path** (missing from
  `.github/releases.json`, or not a file at the release commit): no release was
  created, and a re-run reads the same commit and fails again. Fix the entry on
  `main`, then release the package again as a new version. The tests in
  `.github/test_release.py` check every configured path, so a new package gets
  its `changelog` entry in the pull request that adds it.

## Safeguards

- **Guard.** `release.py check` refuses a tag from another package, a version
  that differs from the manifest, and a commit that is not on `main`.
  `publish-rust.yml` additionally checks the crate list, the `Cargo.toml`
  version, crates.io availability and crate metadata; `publish-ts.yml` runs the
  MySQL suite and a packed-consumer check before uploading.
- **Environments.** `pypi`, `npm` and `crates-io` accept deployments only from
  their tag patterns, so a job started from a branch or another tag cannot
  upload.
- **Tags.** The `release tags` ruleset lets only admins move or delete tags.
  Creating `go/v*` tags is also admin-only, because a Go release is the pushed
  tag itself, with no workflow in between.

## Go

The module is `github.com/action-state-group/capsule-evidence/go`. An admin pushes
`go/v<version>`; the version is fetchable as soon as the tag exists, so a bad
release can only be withdrawn with a `retract` directive in a later version.
CI on `main` covers the module's tests.

Before the tag, fold into `CHANGELOG.md` every `changelog.d` fragment in the commit being
tagged that is not there yet. The tag holds the whole tree, so the fold check counts each of
them as released, including one for another package: list that one under `## Unreleased`.
No Release · Prepare run does this for Go. Merge the fold first. Then, in a clean checkout of
the commit to be tagged (the check reads `CHANGELOG.md` from the working tree), make the tag
locally and run the check; push the tag only if it passes, and `git tag -d` it if not:

```bash
git checkout --detach <commit>
git tag go/v<version>
python scripts/check_changelog_fold.py
```

The module used to be `github.com/action-state-group/capsule-emit/go`. Its last
release is `go/v0.7.1`, which carries a `// Deprecated:` notice naming the new
path (observed with `GOPROXY=direct`, `GOWORK=off` and an empty module cache:
`go list -m -u -json github.com/action-state-group/capsule-emit/go@latest`
reports `v0.7.1` with `"Deprecated": "use github.com/action-state-group/capsule-evidence/go"`).
Both paths share the `go/v*` tag prefix, so once a higher tag declares the new
path, `@latest` of the old path resolves to that tag and the notice is no longer
shown there. Callers of the old path pin `go/v0.7.1` and move to the new path
(the decision recorded in company-internal-all#268).

## capsulectl

The `capsulectl/` module (`github.com/action-state-group/capsule-evidence/capsulectl`)
releases by its tag, `capsulectl/v<version>`, which an admin pushes after the
reviewers' go. The tag is both the Go module version and the trigger of
[`capsulectl-release.yml`](.github/workflows/capsulectl-release.yml), which builds the
binaries, attests them and publishes the GitHub release, after a release reviewer
approves the run. It is not in `releases.json`: no version bump merge tags it and
`release.py` does not read it. The procedure, the verify commands and the
repository settings are in [capsulectl/docs/RELEASING.md](capsulectl/docs/RELEASING.md).

## Registry configuration

Each registry's trusted publisher names this repository, the publisher
workflow file and its environment:

| Registry | Package | Workflow | Environment |
|---|---|---|---|
| PyPI | `capsule-evidence` | `publish-python.yml` | `pypi` |
| PyPI | `capsule-evidence-store` | `publish-python-store.yml` | `pypi` |
| npm | `@action-state-group/capsule-evidence` | `publish-ts.yml` | `npm` or blank |
| crates.io | `capsule-evidence` | `publish-rust.yml` | `crates-io` |
| crates.io | `capsule-evidence-artifact` | `publish-rust.yml` | `crates-io` |
| crates.io | `capsule-evidence-store` | `publish-rust.yml` | `crates-io` |

crates.io offers Trusted Publishing only for a crate that exists, so a crate's
first version is published by hand by one of its crates.io owners.
`capsule-emit-artifact` 0.0.1 was that case (the crate's name before #538). Its manifest was on `main` at
0.0.1 before its `releases.json` entry, so merging the entry tags and
dispatches nothing. An owner runs `cargo publish --locked -p
capsule-emit-artifact` from `rust/` at the merge commit, pushes
`crates/capsule-emit-artifact-v0.0.1` on that commit, and configures the
Trusted Publisher. Pushing the tag starts `publish-rust.yml`, whose check
stops at "already on crates.io": that failure is expected, and the run is not
re-run. `capsule-emit` depends on this crate, so no `capsule-emit` version
after 0.0.8 can publish before it.

`capsule-evidence-store` 0.0.1 was uploaded by hand, so its crates.io Trusted Publisher (repository `capsule-evidence`, workflow `publish-rust.yml`, environment `crates-io`) is configured by a crates.io owner of the crate before the version PR that releases 0.0.2 merges; the publish job's first run shows whether it is set.

PyPI offers a pending trusted publisher for a project that does not exist yet,
so `capsule-evidence-store`'s first version needs no hand upload. Before its
version PR merges, a PyPI account holder adds a pending publisher for the
project name `capsule-evidence-store` (owner `action-state-group`, repository
`capsule-evidence`, workflow `publish-python-store.yml`, environment `pypi`),
and a repository admin adds the tag rule `python-store/v*` to the `pypi`
environment. Release · Prepare cannot raise the `0.0.1.dev0` manifest, so the
first release is a version PR that sets `version = "0.0.1"` by hand. A
`capsule-evidence` release that widens the store's `capsule-evidence` ceiling lands
first or in the same pull request, so the store's first release accepts the
`capsule-evidence` published with it.

Later artifact versions go through the flow above, with one addition: Release
· Prepare raises only the artifact crate's own manifest, so on the same branch
raise the four `capsule-evidence-artifact` requirements that depend on it to the
new version (a 0.0.x requirement matches only that exact version): the two in
`rust/capsule-emit/Cargo.toml`, one in `rust/capsule-emit-store/Cargo.toml`
and one in `rust/capsule-emit-store-interop/Cargo.toml`.

Renaming a publisher workflow breaks publishing until the registry is updated
first. No registry token is stored in this repository. Historical tags and
published versions keep their original layouts.

Renaming the repository breaks publishing too. The repository is
`action-state-group/capsule-evidence` (formerly `capsule-emit`); the package
names changed separately (#538: each package is now published under its
`capsule-evidence` name, and the old names get a final pointer release). A registry owner sets the repository name in the trusted
publisher of each row of the table above to `capsule-evidence`, keeping the
workflow and environment (on npm, "Allowed actions" must include
`npm publish`). For this rename, merge no version bump until every owner has
confirmed and `ts/package.json` on `main` names `capsule-evidence` in
`repository.url` (npm checks it): Release · Tag would tag the bump and start a
publish that fails. No repository in the organization may take the name
`capsule-emit` again: that would break the old Go module path
`github.com/action-state-group/capsule-emit/go` and every old link, which
resolve only through GitHub's rename redirect.
