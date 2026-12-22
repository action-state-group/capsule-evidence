# SPDX-License-Identifier: Apache-2.0
"""capsule-emit-store moved to capsule-evidence-store; this module forwards to ``capsule_evidence_store``.

``import capsule_emit_store`` returns the ``capsule_evidence_store`` package itself, and
``import capsule_emit_store.<name>`` returns the module ``capsule_evidence_store.<name>``
(the same object, not a copy), so isinstance checks and module state are shared.
"""
import importlib
import importlib.abc
import importlib.util
import sys
import warnings

import capsule_evidence_store

warnings.warn(
    "capsule-emit-store has moved to capsule-evidence-store: install capsule-evidence-store and import capsule_evidence_store",
    DeprecationWarning,
    stacklevel=2,
)


class _Forward(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Resolve ``capsule_emit_store.<name>`` to the module ``capsule_evidence_store.<name>``."""

    def find_spec(self, fullname, path=None, target=None):
        if fullname.startswith("capsule_emit_store."):
            return importlib.util.spec_from_loader(fullname, self)
        return None

    def create_module(self, spec):
        module = importlib.import_module("capsule_evidence_store" + spec.name[len("capsule_emit_store"):])
        # The import system stamps the alias's spec on the module it is handed; keep the module's own so
        # importlib.reload() of the real module keeps working after an import through the old name.
        self._own_spec[spec.name] = (module, module.__spec__)
        return module

    def exec_module(self, module):
        """The target module is already executed; put back the spec the import system overwrote."""
        for name, (target, own) in list(self._own_spec.items()):
            if target is module:
                module.__spec__ = own
                del self._own_spec[name]

    _own_spec: dict = {}


if not any(isinstance(finder, _Forward) for finder in sys.meta_path):
    sys.meta_path.insert(0, _Forward())
sys.modules[__name__] = capsule_evidence_store
