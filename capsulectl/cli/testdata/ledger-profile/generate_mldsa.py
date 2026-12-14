"""Writes mldsa/ledger.db with capsule-emit's Python SqlLedger, for the ledger
profile's ML-DSA tests. Run from a checkout of capsule-emit:

    uv run --project <capsule-emit>/python python generate_mldsa.py <empty-dir>

It seals one ML-DSA-65, one ML-DSA-87 and one Ed25519 capsule with throwaway
keys, which are not kept; mldsa/keys.json names each record's id and public key.
"""

import json
import os
import sys
import tempfile
from pathlib import Path

os.environ["CAPSULE_WITNESS"] = "off"

from capsule_evidence import seal, signing  # noqa: E402
from capsule_evidence.sql_ledger import SqlLedger  # noqa: E402

directory = Path(sys.argv[1]).resolve()
with SqlLedger.open(directory):
    pass
records = {}
with tempfile.TemporaryDirectory() as keys:
    os.chdir(keys)
    for n, (name, algorithm) in enumerate([("mldsa65", "ML-DSA-65"), ("mldsa87", "ML-DSA-87"), ("ed25519", "EdDSA")]):
        signer = signing.LocalKeypairSigner(str(Path(keys) / name), algorithm=algorithm)
        sealed = seal(
            {"n": n}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=directory, signer=signer
        )
        public = signer.public_key
        records[name] = {
            "capsule_id": sealed.capsule["capsule_id"],
            "public_key": public if isinstance(public, str) else public.hex(),
        }
(directory / "keys.json").write_text(json.dumps(records, indent=1) + "\n")
