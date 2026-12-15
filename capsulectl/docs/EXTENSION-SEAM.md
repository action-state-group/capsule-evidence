# Extension seam: where a plugin of your own plugs in

`capsulectl` seals evidence and verifies it. Code that reads finished work and draws its own conclusion about it is a plugin of your own; the core imports none. This document says where a plugin plugs in, what it receives, what it returns and how the core records it. There are two points, and neither adds a contract: both are the contracts that already exist.

| | Before the action | After the work |
|---|---|---|
| Contract | [`check-plugin/v0`](CHECK-PLUGIN.md) | [`cli-plugin/v1`](PLUGINS.md), result sealed by `publish` |
| Plugin is | the executable the profile's `rules_checker` pin names | a `capsulectl-<name>` launcher on a trusted plugin root |
| Runs | when `record action` is about to run a command | when a person or schedule runs `capsulectl <name> ...` |
| Receives | one `check-plugin-input/v0` object on stdin | its own arguments, and the core through `CAPSULECTL_BIN` |
| Returns | one `check-plugin-result/v0` object on stdout | whatever it writes, as a capsule-seal-request/v1 file for `publish` |
| Recorded as | a `check-answer/v0` capsule, then a `check-action-record/v0` capsule | the capsule `publish` seals, which the plugin chains to the record it is about |
| Effect on the action | the answer decides whether the command runs | none: the work already happened |

The core never imports a plugin. CI runs `scripts/check-neutral-deps.sh`, which fails when the module's build graph names a module of the `github.com/action-state-group` organization that is not on its neutral list.

## Before the action: a check plugin

The contract is [CHECK-PLUGIN.md](CHECK-PLUGIN.md), unchanged. In short:

1. Pin the plugin on the profile: `capsulectl profile update --profile NAME --rules-checker FILE`, with `protocol` set to `check-plugin/v0`.
2. `capsulectl record action --profile NAME --name ACTION -- COMMAND` runs it with `check-plugin-input/v0` on stdin (the action's name, payload and argv digests, the identity and the caller's context).
3. It answers with one `check-plugin-result/v0` object with `schema`, `decision` (`allow`, `refuse` or `ask_human`), `reasons` and its own `plugin` name and version, and no other member.
4. The core seals the answer as a `check-answer/v0` capsule before the command can start, then seals an action record that cites it. The answer, as parsed, is sealed under `answer`, and its bytes are bound as the capsule's `agent_output`. A plugin that cannot answer is a `refuse`, sealed with the failure class.

A check plugin answers one question, may this action go ahead. Its answer is closed: any member the contract does not name is not a conforming answer, and the core records only what the contract names. A plugin whose output is richer belongs at the second point. [`schemas/extension-seam-vectors`](../schemas/extension-seam-vectors) holds the sealed `check-answer/v0` shape.

## After the work: a plugin and `publish`

The contract is the plugin host's, [PLUGINS.md](PLUGINS.md), unchanged. A plugin that reads finished work:

1. is a `capsulectl-<name>` launcher on a trusted root that passes the `cli-plugin/v1` handshake;
2. runs as `capsulectl <name> ARGS...`, with the core's path in `CAPSULECTL_BIN`;
3. reads the record or bundle it is about through core verbs (`"$CAPSULECTL_BIN" get --profile NAME --capsule-id ID --raw --output FILE`);
4. writes its result as a `capsule-seal-request/v1` file whose `chain` names that record (`{"parent_capsule_id": ID, "relation": "confirms"}`) and whose payload is the plugin's own members, with a `kind` of its own;
5. has the core seal it: `"$CAPSULECTL_BIN" publish --profile NAME --request FILE`.

`confirms` is the registered relation for a capsule that observes its parent. It does not mean the result agrees with the record or approves of it; what the result says is in the payload. `publish` does not require a `chain`, and does not check that the record it names is in the log. A reader who relies on the link fetches that record and verifies it too.

The sealed result is an ordinary capsule of the profile's log, signed with the profile's key, that cites the record it is about. `verify` checks it like any other capsule, and a plugin may never change what `verify` says about the record it read ([PLUGINS.md](PLUGINS.md), "The rule that matters most"). What the payload means is the plugin's own: the core checks the request's shape, canonicalizes the payload to seal it (it must be JSON without floating-point numbers) and attaches no meaning to it.

`cli/extension_seam_test.go` runs a launcher that is not part of this module through exactly these steps and verifies the capsule it published. The request files in [`schemas/extension-seam-vectors`](../schemas/extension-seam-vectors) with the prefixes `after-request-` and `invalid-after-request-` are the accepted and the refused shapes.

## What the core does not do

- It imports no plugin of your own.
- It attaches no meaning to a second-point payload, and it does not change either contract to fit a plugin.
- It does not run a second-point plugin on its own: the plugin runs when it is called, and its result exists only if its launcher published it.
