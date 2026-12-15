# Agent notes

## When the neutrality check fails

CI logs are public, so on every event a `neutrality` run that finds a term says only that it failed, with no term, file or line. For the details, a maintainer who holds the term list runs `main`'s root `.github/neutrality_scan.py` locally on a checkout of the commit that failed, with the list in `NEUTRALITY_TERMS` and `NEUTRALITY_REVEAL=true`, and does not paste the output anywhere public.

## Before every push

Run `scripts/check.sh` from `adapters/buzz` (about 6 s on an Apple-silicon Mac; needs `uv` and `go`). CI's `adapter-buzz` workflow runs this same script on pull requests and main when this folder changes. The one CI check it does not run is the neutrality term scan, which needs the `NEUTRALITY_TERMS` secret (the scanner's self-test runs).
