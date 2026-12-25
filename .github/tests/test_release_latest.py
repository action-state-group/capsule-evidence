"""The Release · Tag step never marks a release Latest, and titles a crate's by its name."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STUBS = {
    "gh": """#!/bin/sh
if [ "$1 $2" = "release view" ]; then exit "${GH_VIEW:-1}"; fi
for a in "$@"; do printf '%s\\037' "$a"; done >> "$GH_LOG"
echo >> "$GH_LOG"
""",
    "git": """#!/bin/sh
exit 2
""",
    "python": """#!/bin/sh
case "$2" in
  changed) cat "$RELEASED" ;;
  check) ;;
  *) echo notes ;;
esac
""",
}


def step_script() -> str:
    workflow = (ROOT / ".github/workflows/tag-release.yml").read_text()
    step = workflow.split("      - name: Tag and publish changed versions\n")[1]
    block = step.split("        run: |\n")[1]
    return "\n".join(line[10:] for line in block.split("\n"))


@unittest.skipUnless(os.name == "posix", "the step is a bash script")
class ReleaseTagStepTests(unittest.TestCase):
    def run_step(self, packages, version, view="1"):
        config = json.loads((ROOT / ".github/releases.json").read_text())
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            for name, body in STUBS.items():
                (tmp / name).write_text(body)
                (tmp / name).chmod(0o755)
            (tmp / "released").write_text("".join(
                f"{p} {version} {config[p]['tag_prefix']}{version} {config[p]['workflow']}\n" for p in packages))
            env = {
                "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp),
                "GH_LOG": str(tmp / "log"), "GH_VIEW": view, "RELEASED": str(tmp / "released"),
                "BEFORE": "before", "GITHUB_SHA": "sha", "GITHUB_REPOSITORY": "o/r",
                "RUNNER_TEMP": str(tmp), "GITHUB_STEP_SUMMARY": str(tmp / "summary"),
            }
            subprocess.run(["bash", "-c", step_script()], cwd=ROOT, env=env, check=True, capture_output=True)
            calls = [line.split("\x1f")[:-1] for line in (tmp / "log").read_text().splitlines()]
        return [c for c in calls if c[:2] == ["release", "create"]]

    def test_every_package_release_is_not_latest_and_crates_are_named_for_the_crate(self):
        config = json.loads((ROOT / ".github/releases.json").read_text())
        for version in ("9.9.9", "9.9.9-rc.1"):
            creates = self.run_step(list(config), version)
            self.assertEqual(len(creates), len(config))
            for package, call in zip(config, creates):
                with self.subTest(package=package, version=version):
                    title = f"{config[package]['tag_prefix']}{version}"
                    if package.startswith("crates/"):
                        manifest = (ROOT / config[package]["manifest"]).read_text()
                        name = next(x.split('"')[1] for x in manifest.splitlines() if x.startswith("name = "))
                        title = f"{name} {version}"
                    self.assertEqual(call[call.index("--title") + 1], title)
                    self.assertIn("--latest=false", call)
                    self.assertEqual("--prerelease" in call, version.endswith("rc.1"))

    def test_the_capsulectl_release_takes_latest(self):
        workflow = (ROOT / ".github/workflows/capsulectl-release.yml").read_text()
        self.assertIn("flags=(--prerelease=false --latest=true)", workflow)
        self.assertNotIn("--latest=false", workflow)

    def test_an_existing_release_is_not_created_again(self):
        self.assertEqual(self.run_step(["crates/capsule-emit"], "9.9.9", view="0"), [])


if __name__ == "__main__":
    unittest.main()
