# SPDX-License-Identifier: Apache-2.0
"""capsule-emit moved to capsule-evidence; this module forwards to ``capsule_evidence``.

``import capsule_emit`` returns the ``capsule_evidence`` package itself, and
``import capsule_emit.<name>`` returns the module ``capsule_evidence.<name>``
(the same object, not a copy), so isinstance checks and module state are shared.
"""
import importlib
import importlib.abc
import importlib.util
import sys
import warnings

import capsule_evidence

warnings.warn(
    "capsule-emit has moved to capsule-evidence: install capsule-evidence and import capsule_evidence",
    DeprecationWarning,
    stacklevel=2,
)


class _Forward(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Resolve ``capsule_emit.<name>`` to the module ``capsule_evidence.<name>``."""

    def find_spec(self, fullname, path=None, target=None):
        if fullname.startswith("capsule_emit."):
            return importlib.util.spec_from_loader(fullname, self)
        return None

    def create_module(self, spec):
        return importlib.import_module("capsule_evidence" + spec.name[len("capsule_emit"):])

    def exec_module(self, module):
        """The target module is already executed."""


if not any(isinstance(finder, _Forward) for finder in sys.meta_path):
    sys.meta_path.insert(0, _Forward())
sys.modules[__name__] = capsule_evidence
