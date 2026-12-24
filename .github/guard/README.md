# Change guard

Some pull requests promise to change no wire format, no pinned vector and no
exported API: hardening work such as benchmarks, fuzz targets, internal
refactors and fixes. The change guard holds a pull request to that promise.

It applies to a pull request whose branch name starts with `harden/`, and to
any pull request by an author listed in the repository variable
`CHANGE_GUARD_AUTHORS` (logins separated by commas, no spaces). Every other
pull request passes without running it, unless its head commit is also the
head of a guarded one. A feature may add a vector set or change an API; these
rules are not for it.

## What it checks

`guard.sh` compares the pull request with the commit it branched from and
prints one line per finding.

It fails on:

- any change to a sealed path: the pinned vector sets, the schemas, the
  licence files, the other languages' trees, a `.gitattributes`, a `go.work`,
  vendored code;
- a change to, or the deletion of, an existing file under a `testdata`
  directory (a new file may be added);
- a deleted `_test.go` file, or fewer `Test` functions in a module than before;
- an added lint suppression, or a build constraint changed in an existing file;
- a `go.mod` whose `go` line, `toolchain` line, direct requirements or `replace`
  lines changed, or whose requirement moved from a tagged version to a
  pseudo-version;
- an exported Go identifier that was removed or whose signature changed (a
  method's kind of receiver and an exported variable's type included), a changed
  struct tag on an exported field, or a changed value of an exported constant;
- a changed `json` or `cbor` shape of any struct, unexported or local ones
  included, or a changed custom marshaller;
- a new exported func, type or var in `go/store` without an added row naming
  it in `docs/store/PORT-PARITY.tsv`.

It lists for review:

- every change under `.github/`, `scripts/`, a `go.mod` or `go.sum`, the
  top-level guides and the agent skill;
- every added `t.Skip`, and every new Go file with a build constraint;
- every requirement whose version changed;
- every exported identifier that was added.

`rules` holds the paths. `guardtool.go` reads the Go files; it parses them and
does not build or run them.

## What follows from the result

| The guard prints | The pull request needs |
|---|---|
| nothing | nothing more |
| lines for review only | one approval of its head commit from a reviewer other than its author |
| a failure | an approval of its head commit from a maintainer listed in `MAINTAINERS.md` |

Neither an author listed in `CHANGE_GUARD_AUTHORS` nor the author of the head
commit can give that approval.

A reviewer is a maintainer, a member of the organization that owns the
repository, or a collaborator on it. An approval of an earlier commit does not
count. A reviewer whose latest review requests changes blocks the pull request.

`.github/change_guard.py` makes this decision. The same job then waits for
every other check on the commit and fails if one of them failed, so requiring
the one status check `change guard` on `main` is enough to let a clean pull
request merge by itself. Set the required check's source to GitHub Actions in
the branch rule, so that no other app's check of the same name counts.

A pull request the guard applies to must be against the default branch; against
any other it fails, and the guard, rules and script always come from the default
branch.

The wait stops at the first failed check, and only a review starts the job
again: after a rerun of the failed check passes, run the `change guard` job
again from the pull request's checks.

A guarded pull request from a fork cannot pass: `leak-lint` fails on a fork,
which gets no secret, and the wait fails with it. A maintainer recreates it on a
branch of this repository.

After an approval, a request for changes or a dismissal, the Change guard
review workflow starts the job again, so the decision is made after the
review. On a pull request from a fork it cannot: run the `change guard` job
again from the pull request's checks.

## What a pull request can and cannot change

The guard, the rules, the script that decides and `MAINTAINERS.md` are read
from the default branch, so a pull request cannot change them for its own run.
Its own files are checked out to be read and are never built or run. The job's
token can only read, and it uses no secret.

The workflow file is different. It runs on `pull_request`, as the other gates
here do, so it is read from the pull request's merge commit, and a pull request
that edits `.github/workflows/change-guard.yml` controls its own check. An
author whose token cannot write workflow files cannot do that, which is how the
check binds an automated author. For any other author, a change to that file
shows in review, and the guard lists it.

## Limits

- The guard reads syntax, not types, and it does not run tests. It does not see
  an assertion made weaker inside a test that still exists, a field that a
  marshaller's helper function writes, or a constant changed through another
  constant. Review is for that.
- It waits for the checks that have started. A workflow that GitHub starts
  more than two minutes late, after every other check has passed, is not
  waited for; its result still shows on the commit and on `main`.
- A status check is matched by its name. Keep the job name `change guard`
  unique among the workflows, and keep that job the only one in its file.

## Run it

On a working tree, against `origin/main`:

```bash
bash .github/guard/guard.sh . .github/guard/rules
```

Its tests, with the tests of the decision, of the wait and of the start after
a review:

```bash
python -m unittest discover -s .github/tests -p 'test_change_guard.py'
```
