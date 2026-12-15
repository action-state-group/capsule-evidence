---
name: check-allowlist
description: The static allow-list check plugin for capsulectl: before a consequential action, run it through `capsulectl record action` and read the answer.
---

# check-allowlist

This is the example check plugin of the `check-plugin/v0` contract ([docs/CHECK-PLUGIN.md](../../../docs/CHECK-PLUGIN.md)). It allows the actions named in its pin, asks a person about the ones named with `--ask`, and refuses everything else.

## Set up

The profile needs the plugin placed in a trusted plugin root and pinned (`profile create --rules-checker pin.json`), the producers' public keys in each profile's `--trusted-key` (the agent's profile trusts the agent; the person's trusts both; `profile update --trusted-key` replaces the whole list), the person's key as `approver_keys` in the pin file (not the agent's own), `--log cll --log-id NAME` on a jsonl profile, and `capsulectl store init`. Every step, with commands, is in [docs/CHECK-PLUGIN.md](../../../docs/CHECK-PLUGIN.md). `capsulectl plugin install` is for verb plugins and does not take this one.

## Use

Run a consequential action through the check, never around it:

    capsulectl record action --profile NAME --name ACTION [--payload FILE] -- COMMAND [ARG...]

- `allow`: the command ran; the result names the answer capsule and the action record.
- `refuse` (exit 8): the command did not run. Report the reasons; do not retry another way.
- `ask_human` (exit 7): the command did not run. Stop and ask the person; they answer with `capsulectl record answer`, and only then do you rerun the same command with `--approval FILE`. If the rerun says "approval used, command did not run, ask again", stop and ask the person to answer again.

## Must never

- run the action by another route after a refuse or ask_human
- answer an ask_human yourself or reuse an approval
