# SPDX-License-Identifier: Apache-2.0
"""Module alias -- ``capsule_evidence.checkpoint.store`` IS ``cll.checkpoint.store``.
See ``capsule_evidence/checkpoint/core.py`` and ``capsule_evidence/checkpoint/__init__.py``
for why.

**Removal horizon: 0.8.** Slated for removal in capsule-evidence 0.8 -- callers
should migrate to ``import cll.checkpoint.store`` directly. Importing this
module emits a ``DeprecationWarning``.
"""
import sys
import warnings

from cll.checkpoint import store as _store

warnings.warn(
    "capsule_evidence.checkpoint.store is a compatibility alias for "
    "cll.checkpoint.store and will be removed in capsule-evidence 0.8 -- "
    "import cll.checkpoint.store directly instead.",
    DeprecationWarning,
    stacklevel=2,
)

sys.modules[__name__] = _store
