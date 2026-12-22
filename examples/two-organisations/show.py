# SPDX-License-Identifier: Apache-2.0
"""Say whether the other organisation recorded the same booking as you did.

    python3 show.py VERIFIED.json PUBLISH.json

VERIFIED.json is what `capsulectl request --response` printed for the other's
reply; PUBLISH.json is what your own `publish` printed. The other side's record
cites the booking it holds by id, and that id covers every field of the booking,
so the two ids are equal only for the same booking.
"""

import json
import sys


def cited(value):
    """Every digest listed under a `references` member, at any depth."""
    if isinstance(value, dict):
        for ref in value.get("references") or []:
            if isinstance(ref, dict) and "digest" in ref:
                yield ref["digest"]
        for child in value.values():
            yield from cited(child)
    elif isinstance(value, list):
        for child in value:
            yield from cited(child)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1]) as f:
        verified = json.load(f)
    with open(sys.argv[2]) as f:
        mine = json.load(f)["sealed_id"]
    if mine in set(cited(verified)):
        print(f"Same booking: their record cites {mine}, the booking you recorded.")
        return
    sys.exit(f"Not the same booking: their record does not cite {mine}, the booking you recorded.")


if __name__ == "__main__":
    main()
