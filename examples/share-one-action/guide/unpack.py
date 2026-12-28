"""Check the starter before extracting beside the app, outside Git."""

import sys
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import mkdtemp
from zipfile import ZipFile

base = Path.cwd().resolve().parent
for folder in (base, *base.parents):
    if (folder / ".git").exists():
        base = folder.parent
if base == Path.home().resolve() or base == base.parent:
    sys.exit(
        "Use a dedicated work folder with the app and guide as siblings outside Git."
    )
data = Path(__file__).with_name("one-action.zip").read_bytes()
if len(sys.argv) != 2 or sha256(data).hexdigest() != sys.argv[1]:
    sys.exit("Starter checksum mismatch. Stop.")
private = Path(mkdtemp(prefix="action-", dir=base))
ZipFile(BytesIO(data)).extractall(private / "kit")
print(private)
