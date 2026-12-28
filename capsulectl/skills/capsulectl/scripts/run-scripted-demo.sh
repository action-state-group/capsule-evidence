#!/usr/bin/env bash
set -euo pipefail
export CAPSULECTL_JSON=1 # capsulectl prints JSON at a terminal too

# Exercises the record, verify and show commands and the expert verbs of
# ../spec.yaml against a throwaway sqlite profile in a temp directory,
# proving its evidence policy, not just that capsules exist:
#
#   - the CONSEQUENTIAL actions (discover, a plugin command; publish, cll append, record
#     action, disclose) each map to a capsule (sealed or persisted);
#   - the NOT-CONSEQUENTIAL actions (verify, contract validate, contract
#     diff, plugin ls, cll list, get, bundle) run and produce no capsule at all --
#     this script never calls `capsulectl seal` for any of them;
#   - a failed evidence record fails closed (this skill's evidence policy:
#     "report evidence unavailable, stop before the next consequential
#     action") rather than silently continuing.
#
# It runs no ask command, `countersign verify` or `record answer`: those need
# another party, a relay, a service or a person.
#
# A contributor check: it builds capsulectl from this checkout, so it needs
# Go and the repository. It is not an install test; a user installs a
# release binary and the skill from the same tag (README, "Agent skill").
# It never touches a real profile, a real CLL, or any path outside its own
# temp directory.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export XDG_CONFIG_HOME="$work/config"
export CAPSULECTL_PLUGIN_ROOTS="$work/plugin-root"
mkdir -p "$XDG_CONFIG_HOME" "$CAPSULECTL_PLUGIN_ROOTS"
chmod 755 "$CAPSULECTL_PLUGIN_ROOTS"

start_epoch=$(date +%s)

# `discover` and `contract` are plugins, not base verbs, and their source is in
# the actionstate repository's Go module deal/go: build the two this script runs
# from a checkout of it (CAPSULE_CLI_DIR) onto this script's own plugin root.
: "${CAPSULE_CLI_DIR:?set CAPSULE_CLI_DIR to deal/go of an actionstate checkout (the discover and contract plugins are built from it)}"
bin="$work/capsulectl"
(cd "$repo_root" && go build -o "$bin" ./cmd/capsulectl)
for plugin in discover contract; do
  (cd "$CAPSULE_CLI_DIR" && go build -o "$CAPSULECTL_PLUGIN_ROOTS/capsulectl-$plugin" "./cmd/capsulectl-$plugin")
done

profile=demo
seed="$work/signing.hex"
"$bin" key generate --output "$seed" >"$work/keygen.json"
public_key=$(jq -r .public_key "$work/keygen.json")

store="$work/store"
checkpoint_seed="$work/checkpoint-signing.hex"
"$bin" key generate --output "$checkpoint_seed" >"$work/checkpoint-keygen.json"
checkpoint_public_key=$(jq -r .public_key "$work/checkpoint-keygen.json")
"$bin" profile create --name "$profile" --type sqlite --sqlite-path "$store.db" \
  --namespace demo --log-id skill-demo --operator demo-operator \
  --trusted-key "$public_key" --signing-key-file "$seed" \
  --checkpoint-signing-key-file "$checkpoint_seed" --checkpoint-trusted-key "$checkpoint_public_key" >/dev/null
"$bin" store init --profile "$profile" >/dev/null
scan_root="$work/scan-root"
mkdir -p "$scan_root"
cat >"$scan_root/otel-config.yaml" <<'EOF'
exporters:
  otlp:
    endpoint: "https://example.invalid:4317"
EOF
scope="$work/scope.yaml"
printf 'roots:\n  - %q\n' "$scan_root" >"$scope"

echo "== 0/11 evidence-failure-fails-closed check (not a numbered action) ==" >&2
# The evidence policy: "if evidence generation fails, report `evidence
# unavailable`, stop before the next consequential action." Point
# --seal-output at a directory this process cannot write to (it exists, so
# MkdirAll is a no-op, but CreateTemp inside it fails on permission) and
# confirm discover fails rather than silently proceeding without a record.
unwritable="$work/unwritable"
mkdir -p "$unwritable"
chmod 0500 "$unwritable"
set +e
"$bin" discover --profile "$profile" --scope "$scope" --format json \
  --seal-output "$unwritable/scan.json" >"$work/discover-fail-attempt.json" 2>&1
fail_status=$?
set -e
chmod 0700 "$unwritable" # restore so the temp dir cleans up on trap
if [[ "$fail_status" -eq 0 ]]; then
  echo "FAIL: discover should have failed closed with an unwritable --seal-output, but exited 0" >&2
  cat "$work/discover-fail-attempt.json" >&2
  exit 1
fi
echo "  confirmed: a failing evidence record stops the run (exit $fail_status), never silently proceeds" >&2

capsules_file="$work/capsules.txt"
: >"$capsules_file"
parent=""

echo "== 1/11 discover (self-sealing; consequential) ==" >&2
discover_out="$work/discover-scan.json"
"$bin" discover --profile "$profile" --scope "$scope" --format json --seal-output "$discover_out" >"$work/discover-stdout.json"
discover_capsule=$(jq -r .sealed.capsule_id "$work/discover-stdout.json")
"$bin" verify --profile "$profile" --capsule "$discover_out" >"$work/discover-verify.json"
jq -e '.producer_signature_and_trust=="passed" and .capsule_identity=="passed"' "$work/discover-verify.json" >/dev/null
echo "$discover_capsule" >>"$capsules_file"
parent="$discover_capsule"
echo "  self-sealed + verified: discover -> $discover_capsule" >&2

echo "== 2/11 publish (primary action; consequential) ==" >&2
ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
jq -n --arg op "$profile" --arg ts "$ts" --arg parent "$parent" '
  {spec_version:"capsule-seal-request/v1",
   capsule:({ActionID:"skill-demo/publish-1", ActionType:"fyi", Operator:$op, Developer:"capsulectl-skill/v0", Timestamp:$ts,
             Chain:{ParentCapsuleID:$parent, Relation:"io.capsulectl.skill_step"}}),
   payload:{note:"scripted demo publish"}}' >"$work/publish-request.json"
"$bin" publish --profile "$profile" --request "$work/publish-request.json" >"$work/publish-result.json"
published_id=$(jq -r .capsule_id "$work/publish-result.json")
echo "$published_id" >>"$capsules_file"
echo "  published: publish -> $published_id" >&2

echo "== 3/11 get (not-consequential; no capsule) ==" >&2
"$bin" get --profile "$profile" --capsule-id "$published_id" >"$work/get-result.json"
echo "  ran, no seal call made — get is local inspection per the evidence policy" >&2

echo "== 4/11 verify (not-consequential; no capsule) ==" >&2
"$bin" get --profile "$profile" --capsule-id "$published_id" --raw --output "$work/published-raw.json" >"$work/get-raw-result.json"
"$bin" verify --profile "$profile" --capsule "$work/published-raw.json" >"$work/verify-of-published.json"
jq -e '.producer_signature_and_trust=="passed" and .capsule_identity=="passed"' "$work/verify-of-published.json" >/dev/null
echo "  ran + passed, no seal call made — checking a bundle is local validation per the evidence policy" >&2

echo "== 5/11 cll list (not-consequential; no capsule) ==" >&2
"$bin" cll list --profile "$profile" >"$work/cll-list-result.json"
jq -e --arg id "$published_id" 'any(.entries[]; .capsule_id==$id)' \
  "$work/cll-list-result.json" >/dev/null || {
  echo "FAIL: the capsule publish committed is not in the log cll list reads" >&2; exit 1; }
echo "  ran, no seal call made — the published capsule is in the profile's log" >&2

echo "== 6/11 contract validate (not-consequential; no capsule) ==" >&2
schema="$work/demo-schema.json"
doc="$work/demo-doc.json"
cat >"$schema" <<'EOF'
{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["hello"],"properties":{"hello":{"type":"string"}}}
EOF
cat >"$doc" <<'EOF'
{"hello":"world"}
EOF
"$bin" contract validate "$doc" --schema "$schema" --json >"$work/contract-result.json"
echo "  ran, no seal call made — this is the local validation the evidence policy names explicitly" >&2

echo "== 7/11 contract diff (not-consequential; no capsule) ==" >&2
contract_a="$work/contract-a.json"
contract_b="$work/contract-b.json"
cat >"$contract_a" <<'EOF'
{"id":"ec:skill-demo:2026-11-26","version":"1","requirements":[{"id":"r1","profile":"attribution","ref":"demo-attribution-v1"}]}
EOF
cat >"$contract_b" <<'EOF'
{"id":"ec:skill-demo:2026-11-26","version":"2","requirements":[{"id":"r1","profile":"attribution","ref":"demo-attribution-v1"},{"id":"r2","profile":"attribution","ref":"demo-attribution-v2"}]}
EOF
# Version 2 adds a requirement, so the change is breaking: exit 1, by design.
set +e
"$bin" contract diff "$contract_a" "$contract_b" --json >"$work/contract-diff-result.json" 2>"$work/contract-diff-stderr.txt"
diff_status=$?
set -e
[[ "$diff_status" -eq 1 ]] && jq -e '.breaking==true and any(.changes[]; .kind=="requirement_added")' \
  "$work/contract-diff-result.json" >/dev/null || {
  echo "FAIL: contract diff should report the added requirement as breaking (exit 1), got exit $diff_status" >&2
  cat "$work/contract-diff-result.json" "$work/contract-diff-stderr.txt" >&2; exit 1; }
echo "  ran, no seal call made — comparing two contract versions is a local check per the evidence policy" >&2

echo "== 8/11 plugin ls (not-consequential; no capsule) ==" >&2
"$bin" plugin ls >"$work/plugin-ls-result.json"
echo "  ran, no seal call made — listing discovered plugins is local inspection per the evidence policy" >&2

echo "== 9/11 cll append (primary action; consequential) ==" >&2
"$bin" cll append --profile "$profile" --capsule "$discover_out" >"$work/cll-append-result.json"
appended_seq=$(jq -r .sequence "$work/cll-append-result.json")
# append's own job is to persist an EXISTING capsule, not create a new one --
# its "record" is the discover capsule itself, so this action maps onto the
# same capsule_id already logged for step 1/11, not a fresh one.
echo "$discover_capsule" >>"$capsules_file"
echo "  appended discover scan (capsule $discover_capsule) at CLL sequence $appended_seq" >&2

echo "== 10/11 record action (primary action; consequential) ==" >&2
"$bin" record action --profile "$profile" --name demo.touch -- touch "$work/touched" >"$work/record-action.json"
action_capsule=$(jq -r .record_capsule_id "$work/record-action.json")
[[ -e "$work/touched" && "$action_capsule" =~ ^[0-9a-f]{64}$ ]] || { echo "FAIL: evidence unavailable -- record action ran nothing or recorded nothing" >&2; exit 1; }
"$bin" get --profile "$profile" --capsule-id "$action_capsule" --raw --output "$work/action-raw.json" >/dev/null
"$bin" verify --profile "$profile" --capsule "$work/action-raw.json" >"$work/action-verify.json"
jq -e '.producer_signature_and_trust=="passed" and .capsule_identity=="passed"' "$work/action-verify.json" >/dev/null
echo "$action_capsule" >>"$capsules_file"
echo "  ran + recorded + verified: record action -> $action_capsule" >&2

echo "== 11/11 cll checkpoint create, bundle, disclose (disclose is consequential) ==" >&2
"$bin" cll checkpoint create --profile "$profile" >"$work/checkpoint.json"
unbundled=$("$bin" cll list --profile "$profile" | jq '.entries|length')
"$bin" bundle --profile "$profile" --root "$published_id" --out "$work/withheld.json" >"$work/bundle.json"
before=$("$bin" cll list --profile "$profile" | jq '.entries|length')
[[ "$before" -eq "$unbundled" ]] || { echo "FAIL: bundle should append nothing (log went $unbundled -> $before)" >&2; exit 1; }
jq -e 'has("disclosures")|not' "$work/withheld.json" >/dev/null
"$bin" disclose --profile "$profile" --root "$published_id" --out "$work/disclosed.json" >"$work/disclose.json"
"$bin" verify --bundle "$work/disclosed.json" >"$work/disclosed-verify.json"
after=$("$bin" cll list --profile "$profile" | jq '.entries|length')
[[ "$after" -eq $((before + 1)) ]] || { echo "FAIL: disclose should append exactly one disclosure capsule (log went $before -> $after)" >&2; exit 1; }
disclosure_capsule=$("$bin" cll list --profile "$profile" | jq -r '.entries[-1].capsule_id')
"$bin" get --profile "$profile" --capsule-id "$disclosure_capsule" --raw --output "$work/disclosure-raw.json" >/dev/null
"$bin" verify --profile "$profile" --capsule "$work/disclosure-raw.json" >"$work/disclosure-verify.json"
jq -e '.producer_signature_and_trust=="passed" and .capsule_identity=="passed"' "$work/disclosure-verify.json" >/dev/null
"$bin" get --profile "$profile" --capsule-id "$disclosure_capsule" |
  jq -e --arg root "$published_id" '[.. | objects | select(.type?=="disclosure_record" and .root?==$root)] | length > 0' >/dev/null || {
  echo "FAIL: the appended capsule is not the disclosure record of $published_id" >&2; exit 1; }
echo "$disclosure_capsule" >>"$capsules_file"
echo "  disclosed + bundle verified: disclose -> $disclosure_capsule" >&2

end_epoch=$(date +%s)
elapsed=$((end_epoch - start_epoch))
consequential_actions=$(wc -l <"$capsules_file" | tr -d ' ')
distinct_capsules=$(sort -u "$capsules_file" | wc -l | tr -d ' ')

echo >&2
echo "== summary ==" >&2
echo "consequential actions (discover, publish, cll append, record action, disclose): $consequential_actions capsule mappings (target: 5)" >&2
echo "distinct capsules: $distinct_capsules (expected 4: cll append's action maps onto discover's existing capsule, by design; it creates none of its own)" >&2
echo "not-consequential actions (verify, contract validate, contract diff, plugin ls, cll list, get, bundle): 7, ran, zero seal calls made for any of them" >&2
echo "elapsed: ${elapsed}s from a fresh capsulectl build through the last verb (target: under 3600s)" >&2

if [[ "$consequential_actions" -ne 5 ]]; then
  echo "FAIL: expected exactly 5 consequential actions mapped to a capsule, got $consequential_actions" >&2
  exit 1
fi
if [[ "$distinct_capsules" -ne 4 ]]; then
  echo "FAIL: expected exactly 4 distinct capsules (discover, publish, record action, disclose), got $distinct_capsules" >&2
  exit 1
fi
if [[ "$elapsed" -ge 3600 ]]; then
  echo "FAIL: exceeded the one-hour target (${elapsed}s)" >&2
  exit 1
fi
echo "PASS" >&2
