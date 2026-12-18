### Added (CI): a check that every `changelog.d` fragment a release ships is folded into `CHANGELOG.md`

`scripts/check_changelog_fold.py` reads the fragments in the trees of the release tags and fails when the first line of one (its `###` heading) is not a line of `CHANGELOG.md`. `scripts/check.sh` runs it, and the Changelog fold workflow runs it on pull requests, on `main` and nightly, so a release that leaves a fragment unfolded can no longer go unnoticed. RELEASING.md step 1 names it. ([#1003](https://github.com/action-state-group/capsule-evidence/issues/1003))
