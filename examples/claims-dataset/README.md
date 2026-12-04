# Claims dataset (fictitious)

**Everything in this dataset is invented.** The insurer, policies, claims,
dates and amounts are made up for examples and tests; none describes a real
company, person or event. Licensed Apache-2.0, like the rest of this
repository.

One file, [`claims.json`](claims.json), holds a small insurance-claims world
that the examples share, so they compare side by side and can assert their
results.

## What is in it

- `insurer`: the fictitious insurer's name.
- `exclusions`: exclusion codes and what each excludes.
- `policies`: `policy_id`, `line`, `active` (false means lapsed),
  `coverage_limit`, `deductible`, and the exclusion codes that apply.
- `prior_claims`: claims already paid, for duplicate detection.
- `claims`: inbound claims. Each has `claim_id`, `policy_id`, `loss_date`
  (YYYY-MM-DD), `peril`, `amount`, and `expected`: the `decision`
  (`approve`, `deny` or `refer`), the `reason`, the `path` it tests, and
  `payout`, `exclusion_code` or `duplicate_of` where they apply. Ids are
  unique across the file.

Every amount is a decimal string with two places, such as `"1250.00"`, never a
JSON number. A float has no single canonical JSON form, so its digest is not
reproducible. capsule-emit's
`seal()` refuses floats; read amounts with `Decimal`.

## Decision rules

Applied in this order; the first that matches decides:

1. The policy is not active: **deny**, `policy_lapsed`.
2. The claim's peril is one of the policy's exclusion codes: **deny**,
   `excluded_peril`.
3. A prior claim on the same policy for the same peril has a loss date within
   `rules.duplicate_window_days` (30) days: **refer**, `duplicate_of_prior`.
4. The amount is over the policy's coverage limit: **refer**, `over_limit`.
5. The amount is not above the policy's deductible: **deny**,
   `below_deductible` (nothing to pay).
6. Otherwise: **approve**, `covered`, payout = amount minus deductible.

| Claim | Path | Expected |
|---|---|---|
| C-1042 | clean approve | approve, payout 1250.00 (2250.00 minus the 1000.00 deductible) |
| C-1043 | over-limit | refer, `over_limit` (18400.00 against a 15000.00 limit) |
| C-1044 | lapsed policy | deny, `policy_lapsed` |
| C-1045 | excluded peril | deny, `excluded_peril` (flood) |
| C-1046 | duplicate of a prior claim | refer, `duplicate_of_prior` (C-0990, 21 days earlier) |
| C-1047 | below the deductible | deny, `below_deductible` (600.00 against a 1000.00 deductible) |

## Who uses it

- The OpenTelemetry quickstarts in [`otel/`](../otel/), options N, 1, 2 and 3:
  each runs claim C-1042.
- `sh otel/run.sh agent` runs the quickstarts' claims agent over every claim
  and checks it reaches each expected decision, and that only the approved
  claim reaches the payments tool.

## How it is checked

[`.github/scripts/check_dataset.py`](../.github/scripts/check_dataset.py)
(standard library only) fails on a float, NaN or repeated key, a missing,
empty or repeated id, a malformed amount or date, a missing field or
reference, a path label the rules do not give, one of the five paths with no
claim, or an expected decision the rules above do not give. CI runs it on
every pull request.
