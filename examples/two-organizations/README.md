# Two organizations

A booking agent (`org-a`) and a venue (`org-b`) agree on a booking. Each records it
with its own key, asks the other for its record of it over plain HTTP, verifies
the answer and checks that both recorded the same booking. No payment, wallet,
plugin or shared service. `capsulectl` does all the recording, signing and
checking. Python only runs the small server and reads JSON.

The two organizations are two directories on one machine. In real use each runs
on its own host, and what they exchange below by copying files (public keys and
record ids) goes over a channel they already trust.

You need `capsulectl`, Python 3.9 or later and `git`. You use four terminals:
one for each organization and one for each organization's server.

## Install capsulectl

You need `capsulectl` 0.1.23 or later. Set `VERSION` to the newest `capsulectl/v*`
release (the one below was the newest when this was written) on the
[releases page](https://github.com/action-state-group/capsule-evidence/releases)
and `PLATFORM` to `darwin-arm64`, `linux-amd64` or `linux-arm64`, then download
the binary and its checksums:

```bash
VERSION=v0.1.27 PLATFORM=darwin-arm64
URL="https://github.com/action-state-group/capsule-evidence/releases/download/capsulectl/$VERSION"
curl -fLO "$URL/capsulectl-$VERSION-$PLATFORM" &&
  curl -fLO "$URL/SHA256SUMS"
```

Then, in the folder you downloaded them to, check the binary (with `sha256sum`,
or `shasum` where there is none) and put it on your `PATH`. A failed check stops
before anything is installed. The last commands replace a `~/.local/bin/capsulectl`
you already have, so copy it aside first if you want to keep it:

```bash
awk -v f="capsulectl-$VERSION-$PLATFORM" '$2 == f { print; n = 1 } END { exit !n }' SHA256SUMS > capsulectl.sha256 &&
  if command -v sha256sum > /dev/null; then sha256sum -c capsulectl.sha256; else shasum -a 256 -c capsulectl.sha256; fi &&
  chmod +x "capsulectl-$VERSION-$PLATFORM" &&
  mkdir -p ~/.local/bin &&
  mv "capsulectl-$VERSION-$PLATFORM" ~/.local/bin/capsulectl &&
  ~/.local/bin/capsulectl --version
```

`~/.local/bin` must be on your `PATH`, ahead of any other folder that holds a
`capsulectl`. Check with `command -v capsulectl`: it should print the full path of
`~/.local/bin/capsulectl`. If it prints another path, that older copy runs
instead.

If you downloaded it in a browser and macOS blocks it, run
`xattr -d com.apple.quarantine ~/.local/bin/capsulectl`.

## Get the files

In the same shell, take them from the same release:

```bash
git clone --branch "capsulectl/$VERSION" https://github.com/action-state-group/capsule-evidence
cd capsule-evidence/examples/two-organizations
```

## 1. Set up each organization

Open one terminal per organization in this directory. In the first:

```sh setup-org-a
export ORG=org-a PEER=org-b PORT=8001 PEER_PORT=8002
```

In the second:

```sh setup-org-b
export ORG=org-b PEER=org-a PORT=8002 PEER_PORT=8001
```

Then run everything below in **both** terminals, one step at a time. Each step
needs the other organization to have finished the step before it.

`XDG_CONFIG_HOME` keeps this organization's `capsulectl` profile in its own
directory, not in yours.

Each organization makes two keys: one signs its records and its requests, one
signs the checkpoints of its log. It publishes both public keys in `exchange/`,
which stands for the channel the two organizations already trust. The `.seed`
files are private keys: they stay in your own directory and never go in
`exchange/`.

```sh keys
export XDG_CONFIG_HOME="$PWD/$ORG/config"
mkdir -p "$ORG" exchange
public_key() { python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])'; }
capsulectl key generate --output "$ORG/signing.seed" | public_key > "exchange/$ORG.pub"
capsulectl key generate --output "$ORG/checkpoint.seed" | public_key > "exchange/$ORG.checkpoint.pub"
```

```sh profile
capsulectl profile create --name "$ORG" --type jsonl --jsonl-path "$PWD/$ORG/book" \
  --namespace "$ORG" --log-id "$ORG-log" --log store --operator "$ORG" \
  --signing-key-file "$PWD/$ORG/signing.seed" --trusted-key "$(cat exchange/$ORG.pub)" \
  --checkpoint-signing-key-file "$PWD/$ORG/checkpoint.seed" \
  --checkpoint-trusted-key "$(cat exchange/$ORG.checkpoint.pub)"
capsulectl --profile "$ORG" store init
```

A file from a `--log store` profile made with a `capsulectl` newer than 0.1.27 needs
`capsulectl` 0.1.27 or later, or actionstate 0.47.0 or later, to read it. Earlier
versions wrongly call it invalid.

## 2. Record the booking

Both organizations publish the same booking, [`booking.json`](booking.json).
`--counterparty` names the other organization's key: only that key can get
this record from you.

```sh record
capsulectl --profile "$ORG" publish --counterparty "$(cat exchange/$PEER.pub)" \
  --request booking.json > "$ORG/publish.json"
capsulectl --profile "$ORG" cll checkpoint create > /dev/null
python3 -c 'import json,sys; print(json.load(sys.stdin)["capsule_id"])' \
  < "$ORG/publish.json" > "exchange/$ORG.record"
cat "$ORG/publish.json"
```

`capsule_id` is your record's id, which you give the other organization.
`sealed_id` is the booking's own id: it is the same in both organizations
because they published the same booking, and any change to the booking changes it.

## 3. Start the servers

Open a new terminal for each organization's server, in this directory. In the
first:

```bash
export ORG=org-a PORT=8001
```

In the second:

```bash
export ORG=org-b PORT=8002
```

Then, in both:

```sh serve
XDG_CONFIG_HOME="$PWD/$ORG/config" python3 serve.py --profile "$ORG" --port "$PORT"
```

[`serve.py`](serve.py) only moves bytes: `capsulectl respond` checks who signed
the request, decides what to answer and signs the reply. It is a sample for this
example, not a server to put on the internet.

## 4. Ask for the other's record

Go back to the two organization terminals.

```sh ask
rm -f "$ORG/request.json" "$ORG/reply.json"
python3 - > "$ORG/ask.json" <<'PY'
import json, os, secrets
record = open(f"exchange/{os.environ['PEER']}.record").read().strip()
print(json.dumps({"subject": {"record": record}, "coverage": {"min_freshness": 1}, "nonce": secrets.token_hex(16)}))
PY
capsulectl --profile "$ORG" request --request "$ORG/ask.json" --responder "$PEER" \
  --output "$ORG/request.json" > "$ORG/asked.json"
capsulectl http ask --request "$ORG/request.json" --request-url "http://127.0.0.1:$PEER_PORT/evidence" \
  --signing-key-file "$ORG/signing.seed" --allow-private-network --output "$ORG/reply.json"
```

`capsulectl` never overwrites a request or an answer, so the first line clears
the last ones. `http ask` signs the request with your signing key. `--allow-private-network`
is needed because these two run on your own machine over plain HTTP; between
hosts, use `https` and leave it out.

`http ask` prints `"outcome":"envelope"`: what arrived was classed as a reply.
Nothing in it is checked yet; step 5 verifies its signature.

## 5. Verify the answer

```sh verify
capsulectl --profile "$ORG" request \
  --for "$(python3 -c 'import json,sys; print(json.load(sys.stdin)["record_id"])' < "$ORG/asked.json")" \
  --response "$ORG/reply.json" \
  --responder-key "$(cat exchange/$PEER.pub)" \
  --responder-checkpoint-key "$(cat exchange/$PEER.checkpoint.pub)" > "$ORG/verified.json"
python3 -c 'import json,sys; print("outcome:", json.load(sys.stdin).get("outcome", "none, see the error above"))' < "$ORG/verified.json"
```

The reply is checked against the two keys you got from the other organization.
The whole answer is in `$ORG/verified.json`. `outcome: artifact` is their record,
`outcome: refusal` is their signed "no". A refusal is a valid reply, so this step exits 0. There is
then no record to compare in step 6.

If the answer doesn't verify, you see an error from `capsulectl`,
`outcome: artifact_verification_failed` or `outcome: none, see the error above`.
Don't go on to step 6. To retry, run
step 4 again: each request gets one answer.

## 6. Show what each holds

```sh show
python3 show.py "$ORG/verified.json" "$ORG/publish.json"
capsulectl --profile "$ORG" get --capsule-id "$(python3 -c 'import json,sys; print(json.load(sys.stdin)["sealed_id"])' < "$ORG/publish.json")" \
  | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["artifacts"][0]["content"], indent=2))'
```

The first command says whether their record cites the booking you recorded
(`Same booking: their record cites <sealed_id>, the booking you recorded.`). The
second prints your own copy of that booking.

This shows that each organization's key signed a record of the same booking. It
doesn't show that the booking is true or was kept, or who is behind a key: you
trust the keys because of how you got them. No outside witness is used here, so
it doesn't prove when each record was made.

## An ask that is refused

Anyone who does not sign with the counterparty's key is refused. In one
organization's terminal, ask for the same record again without signing:

```sh refused
rm -f "$ORG/refused.json"
python3 -c 'import json,sys,secrets; r=json.load(sys.stdin); r["nonce"]=secrets.token_hex(16); print(json.dumps(r))' \
  < "$ORG/ask.json" > "$ORG/unsigned.json"
capsulectl http ask --request "$ORG/unsigned.json" --request-url "http://127.0.0.1:$PEER_PORT/evidence" \
  --allow-private-network --output "$ORG/refused.json"
cat "$ORG/refused.json"
```

The other organization answers with a signed refusal
(`request_unauthenticated`), not the record. The command still exits 0, with
`"outcome":"refusal"`.

## Cleaning up

Stop the servers with Ctrl-C, then `rm -rf org-a org-b exchange`. This also
deletes the example's keys and records.
