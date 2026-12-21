# SPDX-License-Identifier: Apache-2.0
"""The final capsule-emit release forwards to capsule-evidence (run with both installed)."""
import subprocess
import sys


def run(code):
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)


def test_first_import_warns_and_is_the_new_package():
    done = run(
        "import warnings\n"
        "with warnings.catch_warnings(record=True) as seen:\n"
        "    warnings.simplefilter('always')\n"
        "    import capsule_emit\n"
        "import capsule_evidence\n"
        "assert capsule_emit is capsule_evidence\n"
        "assert any(issubclass(w.category, DeprecationWarning) and 'capsule-evidence' in str(w.message) for w in seen), seen\n"
    )
    assert done.returncode == 0, done.stderr


def test_submodules_and_old_commands_resolve_to_the_same_objects():
    done = run(
        "import importlib, capsule_evidence.canonicalization as new\n"
        "assert importlib.import_module('capsule_emit.canonicalization') is new\n"
        "import capsule_evidence.cli as cli\n"
        "assert importlib.import_module('capsule_emit.cli').main is cli.main\n"
        "import capsule_emit.builder as a, capsule_evidence.builder as b\n"
        "assert a is b\n"
    )
    assert done.returncode == 0, done.stderr
