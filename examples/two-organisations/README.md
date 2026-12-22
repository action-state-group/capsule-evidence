# Two organisations

A booking agent (`org-a`) and a venue (`org-b`) agree a booking. Each records it
with its own key, asks the other for its record of it over plain HTTP, verifies
the answer and checks that both recorded the same booking. No payment, wallet,
plugin or shared service: the only tool is `capsulectl`.

The two organisations are two directories on one machine. In real use each runs
on its own host, and what they exchange below by copying files (public keys and
record ids) goes over a channel they already trust.

You need `capsulectl`, Python 3.9 or later and `curl`. You use three terminals:
one for each organisation and one for each organisation's server, four if you
keep both servers running at once.

## Install capsulectl

Download the latest `capsulectl/v*` release from the
[releases page](https://github.com/action-state-group/capsule-evidence/releases)
for your platform, together with `SHA256SUMS`, then check it and put it on your
`PATH`. Replace `VERSION` and the platform with what you downloaded:

`PLATFORM` is `darwin-arm64`, `linux-amd64` or `linux-arm64`. On macOS, use
`shasum -a 256` in place of `sha256sum`.

```bash
VERSION=v0.0.0 PLATFORM=darwin-arm64
sha256sum --ignore-missing -c SHA256SUMS
chmod +x "capsulectl-$VERSION-$PLATFORM"
sudo mv "capsulectl-$VERSION-$PLATFORM" /usr/local/bin/capsulectl
capsulectl --version
```

Answering a request (step 4) needs the release that adds `capsulectl respond`.

## 1. Set up each organisation

Open one terminal per organisation in this directory. In the first:

```sh setup-org-a
export ORG=org-a PEER=org-b PORT=8001 PEER_PORT=8002
```

In the second:

```sh setup-org-b
export ORG=org-b PEER=org-a PORT=8002 PEER_PORT=8001
```

Then run everything below in **both** terminals, one step at a time. Each step
needs the other organisation to have finished the step before it.

`XDG_CONFIG_HOME` keeps this organisation's `capsulectl` profile in its own
directory, not in yours.

Each organisation makes two keys: one signs its records and its requests, one
signs the checkpoints of its log. It publishes both public keys in `exchange/`,
which stands for the channel the two organisations already trust.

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

## 2. Record the booking

Both organisations publish the same booking, [`booking.json`](booking.json).
`--counterparty` names the other organisation's key: only that key can ask for
this record.

```sh record
capsulectl --profile "$ORG" publish --counterparty "$(cat exchange/$PEER.pub)" \
  --request booking.json > "$ORG/publish.json"
capsulectl --profile "$ORG" cll checkpoint create > /dev/null
python3 -c 'import json,sys; print(json.load(sys.stdin)["capsule_id"])' \
  < "$ORG/publish.json" > "exchange/$ORG.record"
cat "$ORG/publish.json"
```

`capsule_id` is your record's id, which you give the other organisation.
`sealed_id` is the booking's own id: it is the same in both organisations
because they published the same booking, and any change to the booking changes it.

## 3. Start the servers

In a new terminal for each organisation, in this directory, with that
organisation's `XDG_CONFIG_HOME`:

```sh serve
XDG_CONFIG_HOME="$PWD/$ORG/config" python3 serve.py --profile "$ORG" --port "$PORT"
```

(`ORG` and `PORT` as in step 1.) [`serve.py`](serve.py) only moves bytes:
`capsulectl respond` checks who signed the request, decides what to answer and
signs the reply.

## 4. Ask for the other's record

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

## 5. Verify the answer

```sh verify
capsulectl --profile "$ORG" request \
  --for "$(python3 -c 'import json,sys; print(json.load(sys.stdin)["record_id"])' < "$ORG/asked.json")" \
  --response "$ORG/reply.json" \
  --responder-key "$(cat exchange/$PEER.pub)" \
  --responder-checkpoint-key "$(cat exchange/$PEER.checkpoint.pub)" > "$ORG/verified.json"
cat "$ORG/verified.json"
```

The reply is checked against the two keys you got from the other organisation.
Look at the `outcome`: `artifact` is their record, `refusal` is their signed
"no". A refusal is a valid reply, so no command fails on it.
An answer that does not verify fails the command. Ask again (step 4) before you
retry: one request takes one answer.

## 6. Show what each holds

```sh show
python3 show.py "$ORG/verified.json" "$ORG/publish.json"
capsulectl --profile "$ORG" get --capsule-id "$(python3 -c 'import json,sys; print(json.load(sys.stdin)["sealed_id"])' < "$ORG/publish.json")"
```

The first command says whether their record cites the booking you recorded. The
second prints your own copy of that booking.

## An ask that is refused

Anyone who does not sign with the counterparty's key is refused. In one
organisation's terminal, ask for the same record again without signing:

```sh refused
rm -f "$ORG/refused.json"
python3 -c 'import json,sys,secrets; r=json.load(sys.stdin); r["nonce"]=secrets.token_hex(16); print(json.dumps(r))' \
  < "$ORG/ask.json" > "$ORG/unsigned.json"
capsulectl http ask --request "$ORG/unsigned.json" --request-url "http://127.0.0.1:$PEER_PORT/evidence" \
  --allow-private-network --output "$ORG/refused.json"
cat "$ORG/refused.json"
```

The other organisation answers with a signed refusal, not the record.

## Cleaning up

Stop the servers with Ctrl-C, then `rm -rf org-a org-b exchange`.
