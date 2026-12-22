# SPDX-License-Identifier: Apache-2.0
"""The final capsule-emit-store release forwards to capsule-evidence-store (run with both installed)."""
import subprocess
import sys


def run(code):
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)


def test_first_import_warns_and_is_the_new_package():
    done = run(
        "import warnings\n"
        "with warnings.catch_warnings(record=True) as seen:\n"
        "    warnings.simplefilter('always')\n"
        "    import capsule_emit_store\n"
        "import capsule_evidence_store\n"
        "assert capsule_emit_store is capsule_evidence_store\n"
        "assert any(issubclass(w.category, DeprecationWarning) and 'capsule-evidence-store' in str(w.message) for w in seen), seen\n"
    )
    assert done.returncode == 0, done.stderr


def test_submodules_resolve_to_the_same_objects():
    done = run(
        "import importlib, capsule_evidence_store.book as new\n"
        "assert importlib.import_module('capsule_emit_store.book') is new\n"
        "from capsule_emit_store.shelf import Shelf\n"
        "import capsule_evidence_store.shelf as s\n"
        "assert Shelf is s.Shelf\n"
    )
    assert done.returncode == 0, done.stderr


def test_reload_of_the_real_module_still_works_after_an_old_name_import():
    done = run(
        "import importlib, capsule_emit_store.errors as old\n"
        "import capsule_evidence_store.errors as new\n"
        "assert old is new and new.__spec__.name == 'capsule_evidence_store.errors'\n"
        "before = new.BookError\n"
        "importlib.reload(new)\n"
        "assert new.BookError is not before\n"
    )
    assert done.returncode == 0, done.stderr
