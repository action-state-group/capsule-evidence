# capsulectl

The command line for an agent that records what it did, asks another party for
their records, verifies what it gets and shows its own. Run the blocks below in
order, in one shell, in an empty directory.

## The four verbs

`capsulectl --help` shows these four. `capsulectl <verb> --help` lists a verb's
commands, and `capsulectl help all` lists every command, plugins included.

| Verb | Commands |
|---|---|
| record | `cll append`, `cll checkpoint create`, `hook`, `import atif`, `publish`, `record action`, `record answer`, `seal` |
| ask | `commitment find`, `countersign request`, `http ask`, `http poll`, `mailbox ask`, `mailbox inbox`, `mailbox poll`, `mailbox reply`, `request`, `respond` |
| verify | `cll verify`, `countersign verify`, `verify`, `verify ucp-checkout` |
| show | `bundle`, `cll list`, `disclose`, `get`, `permalink` |

## Install

**If you use actionstate's plugins** (`capsulectl plugin ls` lists them), do not install `capsulectl` from here: run [actionstate's installer](https://github.com/action-state-group/actionstate#install), which installs `capsulectl` and the plugins together.

```bash
TAG=$(curl -fsSL "https://api.github.com/repos/action-state-group/capsule-evidence/releases?per_page=100" |
  sed -n 's/.*"tag_name": *"\(capsulectl\/v[^"]*\)".*/\1/p' | head -n 1)
BIN=capsulectl-${TAG#capsulectl/}-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
URL=https://github.com/action-state-group/capsule-evidence/releases/download/$TAG
curl -fsSLO "$URL/$BIN" && curl -fsSLO "$URL/SHA256SUMS"
awk -v f="$BIN" '$2 == f { print; n = 1 } END { exit !n }' SHA256SUMS > capsulectl.sha256 &&
  if command -v sha256sum > /dev/null; then sha256sum -c capsulectl.sha256; else shasum -a 256 -c capsulectl.sha256; fi &&
  chmod +x "$BIN" && mkdir -p ~/.local/bin && mv "$BIN" ~/.local/bin/capsulectl
export PATH="$HOME/.local/bin:$PATH"
```

Releases are built for macOS on Apple silicon and Linux on amd64 and arm64.

Intel Macs and Windows are not planned.

## Set up

Two keys and a `--log store` profile, which keeps its own log:

```bash
SIGNING_PUBLIC_KEY=$(capsulectl key generate -o signing.seed | sed -n 's/.*"public_key":"\([0-9a-f]*\)".*/\1/p')
CHECKPOINT_PUBLIC_KEY=$(capsulectl key generate -o checkpoint.seed | sed -n 's/.*"public_key":"\([0-9a-f]*\)".*/\1/p')
capsulectl profile create --name me --type jsonl --jsonl-path "$PWD/store" --log-id my-log \
  --log store --operator "My Org" \
  --signing-key-file "$PWD/signing.seed" --trusted-key "$SIGNING_PUBLIC_KEY" \
  --checkpoint-signing-key-file "$PWD/checkpoint.seed" --checkpoint-trusted-key "$CHECKPOINT_PUBLIC_KEY"
capsulectl store init --profile me
```

Keep the two `.seed` files private.

Whoever reads your files needs `capsulectl` 0.1.27 or later, or actionstate
0.47.0 or later: a `--log store` profile made with 0.1.28 or later writes its log
in a newer format, and earlier versions wrongly call a file from it invalid.

## Record

```bash
cat > seal.json <<JSON
{"spec_version": "capsule-seal-request/v1",
 "capsule": {"ActionID": "first-action", "ActionType": "fyi", "Operator": "My Org",
             "Developer": "my-agent", "Timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"},
 "payload": {"note": "hello"}}
JSON
CAPSULE_ID=$(capsulectl publish --profile me --request seal.json | sed -n 's/.*"capsule_id":"\([0-9a-f]*\)".*/\1/p')
capsulectl cll checkpoint create --profile me
```

## Ask

Write, and record, a request for a record another party holds. It sends nothing;
you send them the file `REQUEST`. This block only writes the request, naming the
record you just made. In a real exchange the other party records with
`--counterparty` set to your `SIGNING_PUBLIC_KEY` and gives you the id to ask for.

```bash
echo "{\"subject\":{\"record\":\"$CAPSULE_ID\"},\"coverage\":{\"min_freshness\":1}}" > ask.json
capsulectl request --profile me --request ask.json --responder them --output REQUEST
```

Answering and checking the answer: [Ask and answer on a store profile](skills/capsulectl/references/capsule-cli.md#ask-and-answer-on-a-store-profile).

## Show

Write a bundle that proves one record under your log's signed checkpoint,
without the originals:

```bash
capsulectl bundle --profile me --root "$CAPSULE_ID" --out bundle.json
```

## Verify

```bash
capsulectl verify --bundle bundle.json
```

This checks that the bundle is intact and that its records are in the log its
checkpoint signs. It does not check whose keys signed them: to rely on another
party's answer, check it with `request --response` under keys you got from them
by a channel you trust.

It answers for the whole file. When the core does not read part of a file, it
hands the file to the installed plugin that checks it. A part
no one checked is never a pass: the line says "Checked in part", the verdict is
`INCOMPLETE` and the exit code is 11.

A release older than capsulectl v0.1.27 or actionstate v0.47.0 calls a file
from a log in the newer `mmr-profile-01` format, as a new `--log store` profile
writes, invalid although it is not. If such a release reads a file as invalid,
update it and verify again.

`capsulectl verify --profile me` checks your own store: every record, log
position and original.

`countersign verify` names a bundle's countersigner from a list you choose;
none is built in. The hosted countersigner at countersign.actionstate.ai
publishes its own:

```bash
capsulectl countersign verify --profile me \
  --directory https://countersign.actionstate.ai/countersigners.json bundle.json
```

A bundle with no countersignature also exits 0, with `"summary":"none"`.

The full command reference is in the [skill](skills/capsulectl/references/capsule-cli.md).
