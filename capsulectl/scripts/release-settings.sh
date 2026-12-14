#!/usr/bin/env bash
# The repository settings the capsulectl release depends on
# (capsulectl/docs/RELEASING.md, "Repository settings"). A repository admin
# runs this; nothing else applies these settings, and the release workflow
# cannot.
#
#   capsulectl/scripts/release-settings.sh            print what would be applied
#   capsulectl/scripts/release-settings.sh --apply    apply it, then print what GitHub holds
#   capsulectl/scripts/release-settings.sh --show     print what GitHub holds
#
# It sets, and touches nothing else:
#   1. Two deployment environments, each approved by one of REVIEWERS:
#      `capsulectl-release` for full releases, accepting only capsulectl/v*
#      tags, and `capsulectl-release-candidate` for pre-releases, accepting
#      only capsulectl/v*-* tags. In both, whoever pushed the tag may approve
#      the run. Admins cannot bypass either.
#   2. One tag ruleset on refs/tags/capsulectl/v*: only admins may create a
#      capsulectl release tag (the same rule as `go release tags` for go/v*).
#      The repository-wide `release tags` ruleset already stops anyone moving
#      or deleting any tag, and immutable releases are already on for the
#      repository; this script only checks the latter.
#
# Re-running it is safe: environments are replaced, the ruleset is updated in
# place by name, and any deployment tag policy other than the one named here
# is removed. After applying, it reads the settings back and fails if GitHub
# holds anything else.
set -euo pipefail

REPO="${REPO:-action-state-group/capsule-evidence}"
REVIEWERS="${REVIEWERS:-ethanyzhang StevenMih}"
mode="${1:-}"
case "$mode" in
  "" | --apply | --show) ;;
  *) echo "usage: $0 [--apply | --show]" >&2; exit 2 ;;
esac

show() {
  for env in capsulectl-release capsulectl-release-candidate; do
    echo "== environment $env"
    gh api "repos/$REPO/environments/$env" \
      --jq '{can_admins_bypass, protection_rules, deployment_branch_policy}' || true
    gh api "repos/$REPO/environments/$env/deployment-branch-policies" \
      --jq '[.branch_policies[] | {name, type}]' || true
  done
  echo "== immutable releases"
  gh api "repos/$REPO/immutable-releases" || true
  echo "== tag rulesets"
  for id in $(gh api "repos/$REPO/rulesets?targets=tag" --jq '.[].id'); do
    gh api "repos/$REPO/rulesets/$id" \
      --jq '{name, enforcement, conditions, rules: [.rules[].type], bypass_actors}'
  done
}

if [ "$mode" = --show ]; then
  show
  exit 0
fi

reviewers_json='[]'
for login in $REVIEWERS; do
  id="$(gh api "users/$login" --jq .id)" || { echo "cannot resolve reviewer $login" >&2; exit 1; }
  reviewers_json="$(jq -c --argjson id "$id" '. + [{type: "User", id: $id}]' <<<"$reviewers_json")"
done

# environment NAME PREVENT_SELF_REVIEW TAG_PATTERN
environment() {
  local body
  body="$(jq -n --argjson reviewers "$reviewers_json" --argjson prevent "$2" '{
    wait_timer: 0,
    prevent_self_review: $prevent,
    reviewers: $reviewers,
    can_admins_bypass: false,
    deployment_branch_policy: {protected_branches: false, custom_branch_policies: true}
  }')"
  if [ "$mode" != --apply ]; then
    printf 'PUT repos/%s/environments/%s\n%s\n' "$REPO" "$1" "$body"
    printf 'POST repos/%s/environments/%s/deployment-branch-policies {"name": "%s", "type": "tag"}\n\n' "$REPO" "$1" "$3"
    return
  fi
  gh api -X PUT "repos/$REPO/environments/$1" --input - <<<"$body" >/dev/null
  local policies id
  policies="$(gh api "repos/$REPO/environments/$1/deployment-branch-policies" --jq '.branch_policies')"
  # Any other pattern could let a tag of the wrong kind into this environment.
  for id in $(jq -r --arg want "$3" '.[] | select(.type != "tag" or .name != $want) | .id' <<<"$policies"); do
    gh api -X DELETE "repos/$REPO/environments/$1/deployment-branch-policies/$id" >/dev/null
  done
  if ! jq -e --arg want "$3" 'any(.[]; .type == "tag" and .name == $want)' <<<"$policies" >/dev/null; then
    gh api -X POST "repos/$REPO/environments/$1/deployment-branch-policies" \
      -f name="$3" -f type=tag >/dev/null
  fi
}

# environment_holds PREVENT_SELF_REVIEW TAG_PATTERN ENVIRONMENT_JSON POLICIES_JSON
# succeeds when GitHub's answers for an environment are what environment set.
environment_holds() {
  jq -e --argjson prevent "$1" --argjson reviewers "$reviewers_json" '
    .can_admins_bypass == false
    and .deployment_branch_policy == {protected_branches: false, custom_branch_policies: true}
    and any(.protection_rules[]; .type == "required_reviewers"
      and .prevent_self_review == $prevent
      and ([.reviewers[] | {type, id: .reviewer.id}] | sort) == ($reviewers | sort))' <<<"$3" >/dev/null \
    && jq -e --arg want "$2" '[.branch_policies[] | {name, type}] == [{name: $want, type: "tag"}]' <<<"$4" >/dev/null
}

# check_environment NAME PREVENT_SELF_REVIEW TAG_PATTERN: fail unless GitHub
# holds exactly what environment set.
check_environment() {
  local got policies
  got="$(gh api "repos/$REPO/environments/$1")"
  policies="$(gh api "repos/$REPO/environments/$1/deployment-branch-policies")"
  if ! environment_holds "$2" "$3" "$got" "$policies"; then
    echo "environment $1 does not hold the settings (see --show). If can_admins_bypass is" >&2
    echo "not false, clear \"Allow administrators to bypass\" in its settings page." >&2
    return 1
  fi
}

# ruleset NAME RULES_JSON BYPASS_JSON
ruleset() {
  local body id
  body="$(jq -n --arg name "$1" --argjson rules "$2" --argjson bypass "$3" '{
    name: $name,
    target: "tag",
    enforcement: "active",
    conditions: {ref_name: {include: ["refs/tags/capsulectl/v*"], exclude: []}},
    rules: $rules,
    bypass_actors: $bypass
  }')"
  if [ "$mode" != --apply ]; then
    printf 'PUT or POST repos/%s/rulesets\n%s\n\n' "$REPO" "$body"
    return
  fi
  id="$(gh api "repos/$REPO/rulesets?targets=tag" --jq ".[] | select(.name == \"$1\") | .id")"
  if [ -n "$id" ]; then
    gh api -X PUT "repos/$REPO/rulesets/$id" --input - <<<"$body" >/dev/null
  else
    gh api -X POST "repos/$REPO/rulesets" --input - <<<"$body" >/dev/null
  fi
}

environment capsulectl-release false 'capsulectl/v*'
environment capsulectl-release-candidate false 'capsulectl/v*-*'

# Repository role id 5 is admin.
ruleset "capsulectl release tags" '[{"type": "creation"}]' \
  '[{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]'

if [ "$mode" = --apply ]; then
  show
  check_environment capsulectl-release false 'capsulectl/v*'
  check_environment capsulectl-release-candidate false 'capsulectl/v*-*'
  # The creation rule on capsulectl/v* tags, and the repository's existing
  # rule that stops anyone but admins moving or deleting any tag.
  tag_rulesets="$(for id in $(gh api "repos/$REPO/rulesets?targets=tag" --jq '.[].id'); do gh api "repos/$REPO/rulesets/$id"; done | jq -s '.')"
  jq -e '
    any(.[]; .name == "capsulectl release tags" and .enforcement == "active"
      and .conditions.ref_name.include == ["refs/tags/capsulectl/v*"]
      and .conditions.ref_name.exclude == []
      and ([.rules[].type] == ["creation"])
      and ([.bypass_actors[] | {actor_id, actor_type, bypass_mode}] == [{actor_id: 5, actor_type: "RepositoryRole", bypass_mode: "always"}]))' \
    <<<"$tag_rulesets" >/dev/null \
    || { echo "the capsulectl release tags ruleset does not hold the settings (see --show)" >&2; exit 1; }
  jq -e '
    any(.[]; .enforcement == "active" and (.conditions.ref_name.include | index("~ALL") != null)
      and .conditions.ref_name.exclude == []
      and ([.rules[].type] | (index("update") != null and index("deletion") != null))
      and ([.bypass_actors[] | {actor_id, actor_type, bypass_mode}] == [{actor_id: 5, actor_type: "RepositoryRole", bypass_mode: "always"}]))' \
    <<<"$tag_rulesets" >/dev/null \
    || { echo "no active ruleset stops anyone but admins updating or deleting every tag (see --show)" >&2; exit 1; }
  if [ "$(gh api "repos/$REPO/immutable-releases" --jq .enabled)" != true ]; then
    echo "immutable releases are not enabled (see --show): turn them on in the repository settings" >&2
    exit 1
  fi
  echo "applied and checked"
fi
