# SPDX-License-Identifier: Apache-2.0
"""The Python side of tests/sql_ledger_interop.rs.

``write DIR KEY N`` opens (creating) the ledger in DIR, appends N ``entry``
records and publishes a checkpoint with the Ed25519 key in KEY. ``read DIR KEY``
reports the count and the stored checkpoint, verified with the key. Both print
one JSON object.
"""
import hashlib
import json
import sys

from capsule_evidence import signing
from capsule_evidence.artifact.record import Record
from capsule_evidence.checkpoint_keys import verify_statement
from capsule_evidence.sql_ledger import SqlLedger

mode, directory, key_path = sys.argv[1:4]
if mode == "seal":
    # Default seal(): an ML-DSA-65 signed capsule, whose public key the record keeps.
    import warnings

    import capsule_evidence

    warnings.simplefilter("ignore")
    ids = [
        capsule_evidence.seal(None, action=f"a{i}", operator="acme", anchor=False, witness=False, ledger=directory).capsule["capsule_id"]
        for i in range(int(sys.argv[4]))
    ]
    print(json.dumps({"ids": sorted(ids)}))
    sys.exit(0)
signer = signing.LocalKeypairSigner(key_path, algorithm="ML-DSA-65" if mode == "write-mldsa" else "EdDSA")
ledger = SqlLedger.open(directory)
try:
    if mode in ("write", "write-mldsa"):
        for i in range(int(sys.argv[4])):
            label = f"py-{i}"
            ledger.append(Record(hashlib.sha256(label.encode()).hexdigest(), label.encode(), b"", record_class="entry"))
        cp = ledger.publish_checkpoint(signer, force=True)
        print(json.dumps({"log_id": cp.log_id, "root": cp.root, "mmr_size": cp.mmr_size, "count": ledger.count()}))
    else:
        state = ledger.checkpoint_state()
        checked = verify_statement(state.checkpoint.bytes, ledger.keys)
        print(
            json.dumps(
                {
                    "count": ledger.count(),
                    "ok": checked.ok,
                    "root": checked.decoded.root,
                    "mmr_size": checked.decoded.mmr_size,
                    "prev_size": checked.decoded.prev_size,
                    "log_id": checked.decoded.log_id,
                }
            )
        )
finally:
    ledger.close()
