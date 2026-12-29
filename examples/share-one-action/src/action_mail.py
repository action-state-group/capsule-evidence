"""Local file transport. Only the signed-in app answers requests."""

import json
import secrets
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from agent_action_capsule import evidence_request as er
from one_action import CLI, HOME, KEY, LEDGER, PICK, bound, read, require, write

from capsule_evidence import answer, answering_public_key

IN = HOME / "in"
OUT = HOME / "out"
WAIT = HOME / "pending"
# Read by the pasted edit, which has no ONE_ACTION_HOME outside the setup shell.
WAITING = Path.home() / ".one-action-waiting"


def hold():
    """Say that an exchange is waiting, before any request can arrive."""
    WAITING.mkdir(parents=True, exist_ok=True)
    (WAITING / HOME.name).write_text(str(HOME))
for folder in (IN, OUT):
    folder.mkdir(mode=0o700, exist_ok=True)


def save(path, data):
    with path.open("xb") as f:
        f.write(data)


def offer():
    item = read(PICK)
    write(
        OUT / "offer.json",
        dict(
            record=item["id"],
            other=item.get("previous") or secrets.token_hex(32),
            answering=answering_public_key(str(LEDGER)),
        ),
    )
    save(OUT / "producer.pub.pem", KEY.read_bytes())
    print("Offered", item["id"], flush=True)


def ask():
    target = read(IN / "offer.json")
    require(
        KEY.read_bytes() != (IN / "producer.pub.pem").read_bytes()
        and target["answering"] != answering_public_key(str(LEDGER)),
        "Use another party with its own keys",
    )
    require(target["record"] != target["other"], "Expected different IDs")
    print("Different signing and answering keys confirmed", flush=True)
    qs = []
    for rid in (target["record"], target["other"]):
        qs.append(
            dict(
                subject=dict(record=rid),
                coverage=dict(min_freshness=1),
                nonce=secrets.token_urlsafe(16),
            )
        )
        print(
            read(PICK)["agent"],
            "asks for",
            rid,
            flush=True,
        )
    write(OUT / "requests.json", qs)


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def owns(digest, caller):
    p = read(PICK)
    return bool(
        isinstance(caller, str)
        and caller.strip()
        and p.get("owner") == caller
        and p["id"] == digest
    )


def only(caller):
    """Allow only the latest record owned by this signed-in caller."""
    return lambda rid: owns(rid, caller)


def reply(allow):
    reqs = read(IN / "requests.json")
    require(len(reqs) == 2, "Expected two requests")

    offered = read(OUT / "offer.json")
    require(
        offered["answering"] == answering_public_key(str(LEDGER)),
        "Answering key changed",
    )
    answers = []
    require(
        [q["subject"]["record"] for q in reqs] == [offered["record"], offered["other"]],
        "Unexpected request order",
    )
    for q in reqs:
        rid = q["subject"]["record"]
        data = answer(wire(q), ledger=str(LEDGER), allow=allow)
        refused = isinstance(er.parse_reply(data), er.Refusal)
        answers.append(data.hex())
        print(
            read(PICK)["agent"],
            "refused" if refused else "answered",
            rid,
            flush=True,
            file=sys.stderr,
        )
    # Never append answers for a different nonce. Replace the entire batch.
    with tempfile.NamedTemporaryFile(dir=OUT, delete=False) as tmp:
        tmp.write(wire(answers))
    require(
        reqs == read(IN / "requests.json"), "Requests changed. Run python -m exchange answer again."
    )
    Path(tmp.name).replace(OUT / "answers.json")


def expected(output):
    """Intact and signed by the key supplied; only coverage and witness open."""
    try:
        result = json.loads(output)
        status = {c["name"]: c["status"] for c in result["checks"]}
        (item,) = result["records"]
        return (
            result["verdict"] == "INCOMPLETE"
            and "fail" not in status.values()
            and all(
                status[name] == "pass"
                for name in (
                    "records",
                    "signatures",
                    "graph_closure",
                    "checkpoint",
                    "per_record_membership",
                )
            )
            and item["signature"] == "authored"
            and item["key_source"] == "caller"
        )
    except (ValueError, KeyError, TypeError):
        return False


def check():
    target = read(IN / "offer.json")
    reqs = read(OUT / "requests.json")
    replies = read(IN / "answers.json")
    require(len(reqs) == len(replies) == 2, "Expected two answers")
    key = target["answering"]
    require(
        [r["subject"]["record"] for r in reqs] == [target["record"], target["other"]],
        "Request changed",
    )
    for i, raw in enumerate(replies):
        q = wire(reqs[i])
        rid = reqs[i]["subject"]["record"]
        obj = er.parse_reply(bytes.fromhex(raw))
        if isinstance(obj, er.Refusal):
            require(
                obj.key_id == key
                and er.verify_refusal_offline(obj)
                and obj.request_digest == er.request_digest(q)
                and er.check_refusal(obj.to_dict()).conformant,
                "Unbound refusal",
            )
            print("Signed refusal", rid, obj.reason, flush=True)
            require(
                i == 1 and obj.reason == "no_such_subject",
                "Expected the offered action",
            )
        else:
            require(i == 0 and rid == target["record"], "Unexpected disclosure")
            obj.verify_for(q, key)
            item = bound(json.loads(obj.artifact), rid)
            bundle = HOME / "received.json"
            bundle.write_bytes(obj.artifact)
            cmd = CLI + [
                "verify",
                "--bundle",
                str(bundle),
                "--public-key-file",
                str(IN / "producer.pub.pem"),
            ]
            print(shlex.join(cmd), flush=True)
            p = subprocess.run(cmd, text=True, capture_output=True)
            print(p.stdout.rstrip(), "Exit " + str(p.returncode), sep="\n", flush=True)
            # Decide from the machine result, not from the words printed above.
            run = subprocess.run(cmd + ["--json"], text=True, capture_output=True)
            require(
                p.returncode == run.returncode == 2 and expected(run.stdout),
                "Unexpected verification. Stop",
            )
            print(
                "Received 1 from", item["developer"], item["action_id"], rid, flush=True
            )
