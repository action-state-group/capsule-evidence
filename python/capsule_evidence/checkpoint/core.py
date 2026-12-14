# SPDX-License-Identifier: Apache-2.0
"""Module alias -- ``capsule_evidence.checkpoint.core`` IS ``cll.checkpoint.core``.

See ``capsule_evidence/checkpoint/__init__.py`` for why this package graduated
to the ``cll`` library (CLL extraction, 2026-09-01) and why this is a
true alias (``sys.modules`` substitution), not a ``from ... import *``
re-export: several tests and internal call sites monkeypatch module-level
attributes (e.g. ``DEFAULT_TS_URL``) on ``capsule_evidence.checkpoint.<name>``
and expect the real functions living in ``cll.checkpoint.<name>`` to see
the patched value -- true only if both names resolve to the SAME module
object, not two independently-initialized copies of its names.

**Removal horizon: 0.8.** This compat alias is slated for removal in
capsule-evidence 0.8 -- callers should migrate to ``import cll.checkpoint.core``
directly. Importing this module emits a ``DeprecationWarning``.
"""
import sys
import warnings

from cll.checkpoint import core as _core

warnings.warn(
    "capsule_evidence.checkpoint.core is a compatibility alias for "
    "cll.checkpoint.core and will be removed in capsule-evidence 0.8 -- "
    "import cll.checkpoint.core directly instead.",
    DeprecationWarning,
    stacklevel=2,
)

sys.modules[__name__] = _core
