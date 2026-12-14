# SPDX-License-Identifier: Apache-2.0
"""Module alias -- ``capsule_evidence.checkpoint.emit`` IS ``cll.checkpoint.emit``.
See ``capsule_evidence/checkpoint/core.py`` and ``capsule_evidence/checkpoint/__init__.py``
for why.

**Removal horizon: 0.8.** Slated for removal in capsule-evidence 0.8 -- callers
should migrate to ``import cll.checkpoint.emit`` directly. Importing this
module emits a ``DeprecationWarning``.
"""
import sys
import warnings

from cll.checkpoint import emit as _emit

warnings.warn(
    "capsule_evidence.checkpoint.emit is a compatibility alias for "
    "cll.checkpoint.emit and will be removed in capsule-evidence 0.8 -- "
    "import cll.checkpoint.emit directly instead.",
    DeprecationWarning,
    stacklevel=2,
)

sys.modules[__name__] = _emit
