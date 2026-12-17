# SPDX-License-Identifier: Apache-2.0
"""SHA256SUMS must match the files it lists (#971).

The manifest records the bytes of the tuple's inputs and outputs. A file edited
without refreshing its line leaves a recorded hash nobody can reproduce.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Files the manifest must keep listing, so deleting a line cannot silence the
# check. Files left out on purpose (negative_control.json, see
# NEGATIVE_CONTROLS.md) are not here.
REQUIRED = {
    "agent_card.json",
    "task_request.json",
    "seal_boundary_tuple.py",
    "boundary_seal_output.json",
    "negative_variant.json",
    "boundary_seal_rules.md",
}


LINE = re.compile(r"([0-9a-fA-F]{64}) [ *](.+)")


def problems(directory: Path) -> list[str]:
    """Every way directory's SHA256SUMS disagrees with the directory.

    Each line is checked on its own, as `sha256sum -c` does, so a repeated name
    cannot hide a stale line behind a correct one.
    """
    found: list[str] = []
    listed: set[str] = set()
    text = (directory / "SHA256SUMS").read_text(encoding="utf-8")
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = LINE.fullmatch(line)
        if not match:
            found.append(f"SHA256SUMS line {number}: not in sha256sum format")
            continue
        recorded, name = match.group(1).lower(), match.group(2)
        listed.add(name)
        path = directory / name
        if not path.is_file():
            found.append(f"{name}: listed but missing")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != recorded:
            found.append(f"{name}: SHA256SUMS records {recorded}, the file hashes to {actual}")
    found.extend(f"{name}: not listed in SHA256SUMS" for name in sorted(REQUIRED - listed))
    return found


class ManifestTest(unittest.TestCase):
    def test_directory_matches_its_manifest(self):
        self.assertEqual([], problems(HERE), "refresh SHA256SUMS: sha256sum <file> for each line")


class DetectionTest(unittest.TestCase):
    """problems() must fail on the defects it exists to catch."""

    def build(self, files: dict[str, bytes], listed: set[str]) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name, data in files.items():
            (root / name).write_bytes(data)
        lines = [f"{hashlib.sha256(files[n]).hexdigest()}  {n}" for n in sorted(listed)]
        (root / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return root

    def files(self) -> dict[str, bytes]:
        return {name: name.encode() for name in REQUIRED}

    def test_consistent_directory_passes(self):
        self.assertEqual([], problems(self.build(self.files(), REQUIRED)))

    def test_changed_file_is_reported_by_name(self):
        root = self.build(self.files(), REQUIRED)
        (root / "agent_card.json").write_bytes(b"edited")
        found = problems(root)
        self.assertEqual(1, len(found))
        self.assertTrue(found[0].startswith("agent_card.json: SHA256SUMS records "))

    def test_deleted_manifest_line_is_reported(self):
        root = self.build(self.files(), REQUIRED - {"agent_card.json"})
        self.assertEqual(["agent_card.json: not listed in SHA256SUMS"], problems(root))

    def test_stale_line_is_not_hidden_by_a_repeated_correct_one(self):
        root = self.build(self.files(), REQUIRED)
        good = (root / "SHA256SUMS").read_text(encoding="utf-8")
        stale = "0" * 64 + "  agent_card.json\n"
        (root / "SHA256SUMS").write_text(stale + good, encoding="utf-8")
        found = problems(root)
        self.assertEqual(1, len(found))
        self.assertTrue(found[0].startswith("agent_card.json: SHA256SUMS records "))

    def test_binary_marker_lines_are_read(self):
        root = self.build(self.files(), REQUIRED)
        text = (root / "SHA256SUMS").read_text(encoding="utf-8")
        (root / "SHA256SUMS").write_text(text.replace("  ", " *"), encoding="utf-8")
        self.assertEqual([], problems(root))

    def test_malformed_line_is_reported(self):
        root = self.build(self.files(), REQUIRED)
        with open(root / "SHA256SUMS", "a", encoding="utf-8") as manifest:
            manifest.write("not a checksum line\n")
        self.assertEqual(["SHA256SUMS line 7: not in sha256sum format"], problems(root))

    def test_listed_but_missing_file_is_reported(self):
        files = self.files()
        root = self.build(files, REQUIRED)
        (root / "task_request.json").unlink()
        self.assertEqual(["task_request.json: listed but missing"], problems(root))


if __name__ == "__main__":
    unittest.main()
