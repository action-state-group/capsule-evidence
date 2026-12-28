"""Run from the app folder in the setup shell. Never import the app."""

import os
import sys
from pathlib import Path
from zipfile import BadZipFile, ZipFile


def readiness():
    try:
        kit = Path(os.environ["ONE_ACTION_HOME"]).resolve() / "kit"
        if str(kit) not in sys.path:
            raise KeyError
        # Compare every file with the archive before importing any of them.
        try:
            with ZipFile(Path(__file__).with_name("one-action.zip")) as starter:
                for name in starter.namelist():
                    if (kit / name).read_bytes() != starter.read(name):
                        raise ValueError
        except (OSError, ValueError, BadZipFile):
            return "Recording off. Restore the original private kit folder or run `. ../guide/start.sh` and replace the edits from `python -m action_setup service`. Restart the server."
        from action_ready import check
    except (ImportError, KeyError, OSError, SystemExit):
        return "Use the app folder and the shell where you ran setup."
    else:
        try:
            return check(sys.argv[1:])
        except Exception:
            return "Could not read the edit or its running process. Check setup."


reason = readiness()
if reason and not reason.startswith("READY for "):
    sys.exit(" ".join(reason.split()) + " Not ready: do not run your test yet.")
print(reason or "READY (file only, no server checked)")
