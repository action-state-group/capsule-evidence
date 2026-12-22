# SPDX-License-Identifier: Apache-2.0
"""Say whether the other organization recorded the same booking as you did.

    python3 show.py VERIFIED.json PUBLISH.json

VERIFIED.json is what `capsulectl request --response` printed for the other's
reply; PUBLISH.json is what your own `publish` printed. The other side's record
cites the booking it holds by id, and that id covers every field of the booking,
so the two ids are equal only for the same booking.
"""

import json
import sys


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1]) as f:
        verified = json.load(f)
    with open(sys.argv[2]) as f:
        mine = json.load(f)["sealed_id"]
    if "outcome" not in verified:
        sys.exit("Nothing to compare: there is no verified answer. Fix the error in step 4 or 5 first.")
    if verified["outcome"] != "artifact":
        sys.exit(f"Nothing to compare: their answer is a {verified.get('outcome')}, not their record.")
    # Their record cites the one booking it holds. Anything else is not this example's record.
    cited = [ref.get("digest") for ref in verified["capsule"].get("references", [])]
    if len(cited) != 1:
        sys.exit(f"Cannot compare: their record cites {len(cited)} things, not one booking.")
    if cited == [mine]:
        print(f"Same booking: their record cites {mine}, the booking you recorded.")
        return
    sys.exit(f"Not the same booking: their record does not cite {mine}, the booking you recorded.")


if __name__ == "__main__":
    main()
