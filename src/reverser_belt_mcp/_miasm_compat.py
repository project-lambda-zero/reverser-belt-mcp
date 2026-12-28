"""pyparsing compatibility shim for miasm, applied on import.

``miasm.core.cpu`` (through miasm 0.1.4) references
``pyparsing.operatorPrecedence`` at module load. pyparsing 3.0 removed
that camelCase alias in favor of ``infixNotation`` / ``infix_notation``.
On a fresh interpreter with pyparsing >= 3.0 the first ``Machine(arch)``
construction raises ``AttributeError: module 'pyparsing' has no
attribute 'operatorPrecedence'`` from deep inside miasm's arch import.

Because that failure can surface inside a background worker thread whose
exception is not part of the caught set, the tool silently never
produces a result. Importing this module before any miasm import fires
restores the old name. The shim is idempotent and version-safe: if
``operatorPrecedence`` still exists it is a no-op, and if
``infixNotation`` is also missing (very old pyparsing) nothing happens
and miasm imports on its own.

Every module that imports miasm -- directly or transitively -- must
import this module first so the shim is in place regardless of which
entry path loads miasm first.
"""
from __future__ import annotations

import logging

__all__ = ["applied"]

_log = logging.getLogger(__name__)

applied = False

try:
    import pyparsing as _pp

    if not hasattr(_pp, "operatorPrecedence") and hasattr(_pp, "infixNotation"):
        _pp.operatorPrecedence = _pp.infixNotation
        applied = True
        _log.info(
            "shimmed pyparsing.operatorPrecedence -> infixNotation for "
            "miasm compatibility",
        )
except ImportError:
    # pyparsing missing -- miasm imports fail on their own with a clean
    # ImportError, handled by each tool's own error path.
    pass
