#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build guide/one-action.zip from src/ and write its digest into guide/start.sh.

python build.py          write both
python build.py --check  exit 1 when either differs from what src/ builds
"""

import hashlib
import io
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE / "guide" / "one-action.zip"
START = HERE / "guide" / "start.sh"
DIGEST = re.compile(r"\b[0-9a-f]{64}\b")


def members():
    return sorted(p for p in (HERE / "src").iterdir() if p.suffix in (".py", ".json"))


def build():
    """The same bytes on every machine: fixed order and metadata, no compression."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for path in members():
            info = zipfile.ZipInfo(path.name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o600 << 16
            archive.writestr(info, path.read_bytes())
    return out.getvalue()


def main(args):
    if args not in ([], ["--check"]):
        sys.exit("Use python build.py or python build.py --check")
    data = build()
    script = START.read_text(encoding="utf-8")
    pinned, found = DIGEST.subn(hashlib.sha256(data).hexdigest(), script)
    if found != 1:
        sys.exit(f"{START.name}: expected one digest, found {found}")
    if args:
        stale = []
        if not ARCHIVE.is_file() or ARCHIVE.read_bytes() != data:
            stale.append(ARCHIVE.name)
        if pinned != script:
            stale.append(START.name)
        if stale:
            sys.exit(f"Out of date: {', '.join(stale)}. Run python build.py.")
        return
    ARCHIVE.write_bytes(data)
    START.write_bytes(pinned.encode("utf-8"))


if __name__ == "__main__":
    main(sys.argv[1:])
