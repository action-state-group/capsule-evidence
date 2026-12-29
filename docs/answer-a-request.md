# Let another party ask for one record

Your app seals what it does. Someone on the other side of an action can ask for
that one record and check it, without seeing the rest of your ledger.

No other side to ask yet? Do not build one: the
[share one action](../examples/share-one-action/guide/START.md) kit runs it as a
separate process, for a record the kit makes. Once the page's first record is
made, one command starts it: `python -m exchange start`.

It serves a ledger in a directory; a database ledger is refused for now.

Install it in your app (`pip install capsule-evidence`). Give the other side the
record's id with the result, so they know what to ask for, and note who it is for:

```python
record = capsule_evidence.seal(order, action="cancel", operator="acme", ledger="capsule-ledger")
partner_of[record.capsule_id] = requester  # your app's own store and sign-in
return {"result": result, "record_id": record.capsule_id}
```

Add one route to the app you already have. `allow(record_digest)` is where your
own sign-in decides; it has no default. It gets the id the request names, not the
record, and is also called for ids your app never issued, so it must return
`False` for those rather than raise. Turn away a caller you have not signed in
before this: an id with no noted requester must not match a caller with none.

```python
from capsule_evidence import answer

reply = answer(request_bytes, ledger="capsule-ledger",
               allow=lambda digest: requester is not None and partner_of.get(digest) == requester)
```

`reply` is the bytes to send back: the record with its proof that it is in your
log, or a signed refusal. A record you do not hold and a record `allow` turns
down get the same refusal, after the same steps. If `allow` raises, the request
is refused and the error is logged. A refused request writes nothing
to your ledger; an allowed one can write a checkpoint there.

Replies and refusals are signed by an answering key, made when you first read
its public key or serve a record, and kept
beside the ledger as `capsule-ledger.answering_key.pem`. It is not the key your
records are signed with: the record inside a reply carries your app's own
signature. An asker can tie a refusal to your app only by getting the answering
public key from you, so read it before the first request: a refusal sent before
the key exists is signed with a key used once, which ties it to nobody. Give them
both public keys once:

- `capsule_evidence.answering_public_key("capsule-ledger")`, a line of hex
- the file `capsule-ledger.signing_key.pub.pem`, beside the ledger

On a database ledger (a `mysql://` or `postgres://` address with `#name`), pass
`answering_key_path=` to `answer` and `answering_public_key`: the answering key is
a file, and no path is made from an address. Cutting a checkpoint there also needs
`CAPSULE_SIGNING_KEY_PATH`.

## The asking side

`pip install capsule-evidence`, then send an Evidence Request to the route and
check what comes back. `record_id` came with the result; `answering_key` is the
hex line; `url` is the route:

```python
import json, secrets, sys, urllib.request
from agent_action_capsule import evidence_request as er

request = json.dumps({"subject": {"record": record_id},
                      "coverage": {"min_freshness": 1},
                      "nonce": secrets.token_urlsafe(16)}).encode()
# add your sign-in header here, as for any call to the app
octets = urllib.request.urlopen(urllib.request.Request(url, data=request)).read()
reply = er.parse_reply(octets)
if isinstance(reply, er.Refusal):
    theirs = (reply.key_id == answering_key and er.verify_refusal_offline(reply)
              and reply.request_digest == er.request_digest(request)
              and er.check_refusal(reply.to_dict()).conformant)
    # A no_such_subject refusal does not tell you whether the record exists.
    sys.exit(f"refused: {reply.reason}" if theirs else "a refusal that is not theirs to this request")
else:
    reply.verify_for(request, answering_key)
    open("record.bundle.json", "wb").write(reply.artifact)
```

```bash
capsule-evidence verify --bundle record.bundle.json --public-key-file capsule-ledger.signing_key.pub.pem
```

Expect `INCOMPLETE` (exit 2) with no `FAIL` line. Of the seven rows:

- the record's id, and the records it cites, print `PASS`;
- the signature prints `–`, not `PASS`: it checked against a key, but a key does
  not say who holds it, so `verify` never marks that row as a plain pass;
- the checkpoint, and the record's place in the log, print `PASS` (a checkpoint
  signed by an earlier version prints `EARLIER FORM` instead);
- that the app chose no other records to show you, and an outside witness's
  receipt, print `NOT SHOWN`.
