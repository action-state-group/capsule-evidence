# Check plugins (`check-plugin/v0`)

A check plugin decides, before a consequential action runs, whether the action may run. `capsulectl record action` runs the profile's pinned check on one JSON input, reads one JSON answer, seals that answer as a capsule, and only then lets the command run. The core knows no plugin by name: any executable that speaks this contract works. `capsulectl/examples/check-allowlist` is a minimal one.

A check plugin is not a `capsulectl-<name>` verb plugin. `capsulectl plugin install` is for those and refuses a check plugin, because it expects the start-up reply of a verb plugin. A check plugin is placed in a trusted plugin root and pinned on the profile, as below.

## The contract

- Input, on stdin: `{"schema": "check-plugin-input/v0", "action": {"name", "payload_digest", "argv_digest", "payload"?}, "identity": {"operator", "developer"}, "context"?}`. The payload itself is sent only when the pin sets `send_payload`.
- Answer, on stdout, one object: `{"schema": "check-plugin-result/v0", "decision": "allow" | "refuse" | "ask_human", "reasons": [{"code", "text"}], "plugin": {"name", "version"}}`. A refuse or ask_human answer needs at least one reason.
- A check that cannot answer (a bad answer, a failure, a timeout, a swapped executable) is recorded as a refusal: the command does not run and the exit is 8, with the reason. Only an `ask_human` answer holds the action for a person (exit 7).

## Set one up

The agent signs its records with one key; a person answers `ask_human` with another. A profile's `--trusted-key` list is the producers it accepts, and `profile update --trusted-key` replaces the whole list, so name every key that should stay.

This walk-through keeps both keys in one account to show the flow. That is a demonstration, not independent approval: an agent that can read `person.key` can answer for the person. In use, the approver's private key stays with the person, on their own machine, and only its public key is pinned.

1. Make the two keys: `capsulectl key generate -o agent.key` and `capsulectl key generate -o person.key` (each prints its public key).
2. Build the example from this repository (`(cd capsulectl && go build -o ../check-allowlist ./examples/check-allowlist)`, in a subshell so the commands below keep running from the directory that holds your keys) and put the executable in a trusted plugin root, owned by you and not writable by others: `mkdir -p ~/.local/lib/capsulectl/plugins && cp check-allowlist ~/.local/lib/capsulectl/plugins/` (the roots are listed in the error `profile create --rules-checker` gives for any other path; `CAPSULECTL_PLUGIN_ROOTS` overrides them).
3. Write the pin file, with the person's public key as the approver (the agent's own key is refused as an approver):

       {"protocol": "check-plugin/v0",
        "command": ["/ABSOLUTE/PATH/TO/.local/lib/capsulectl/plugins/check-allowlist", "--allow", "deploy", "--ask", "wipe"],
        "approver_keys": ["PERSON_PUBLIC_KEY_HEX"]}

4. Create the agent's profile, trusting its own public key, and initialise its store:

       capsulectl profile create --name demo --type jsonl --jsonl-path ./store \
         --signing-key-file agent.key --operator me --namespace demo \
         --log cll --log-id demo \
         --trusted-key AGENT_PUBLIC_KEY_HEX \
         --rules-checker pin.json
       capsulectl store init --profile demo

5. Create the person's profile (its own signing key and store; it trusts both keys, to read the agent's answer and to verify its own) and initialise it: `capsulectl profile create --name person --type jsonl --jsonl-path ./pstore --signing-key-file person.key --operator me --namespace person --log cll --log-id person --trusted-key AGENT_PUBLIC_KEY_HEX --trusted-key PERSON_PUBLIC_KEY_HEX`, then `capsulectl store init --profile person`.

## Run it

    capsulectl record action --profile demo --name deploy -- echo deployed
    capsulectl record action --profile demo --name wipe -- echo wiped

The first is allowed and the command runs. The second is `ask_human`: exit 7, the command did not run.

The ask names `answer_capsule_id`. The person reads it and answers; the agent then reruns the same command with the approval, once:

    capsulectl get --profile demo --capsule-id ANSWER_ID --raw --output answer.json
    capsulectl record answer --profile person --check answer.json --allow --reason "checked with the owner" --out approval.json
    capsulectl record action --profile demo --name wipe --approval approval.json -- echo wiped

The rerun answers `allow_by_human` and the command runs.

An approval works for the same command once; a second use says "approval used, command did not run, ask again". A name the plugin does not allow is refused (exit 8) and the command does not run.

## Verify and bundle

Verify the store, then cut a checkpoint before bundling: a bundle needs one. Checkpoints are signed by their own key, not the record-signing key, so make a third key first (`capsulectl key generate -o cp.key`, which prints `CP_PUBLIC_KEY_HEX`).

    capsulectl verify --profile demo
    capsulectl profile update --profile demo --checkpoint-signing-key-file cp.key --checkpoint-trusted-key CP_PUBLIC_KEY_HEX
    capsulectl cll checkpoint create --profile demo
    capsulectl bundle --profile demo --root RECORD_CAPSULE_ID --out bundle.json
    capsulectl verify --bundle bundle.json

## Common mistakes

- Pasting a command line with a trailing `#` comment: the approval binds the exact argument list, and an interactive zsh passes the comment as arguments, so the replay is refused as a different action.
- Replacing a key list with one key: `profile update --trusted-key`, `--trusted-cose-key` and `--checkpoint-trusted-key` each replace their whole list, so name every key that should stay.
