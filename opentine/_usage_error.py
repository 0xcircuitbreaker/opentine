"""A refused flag combination raised below the CLI layer (0.99.12).

Subclasses ``ValueError`` so every existing ``except ValueError`` still catches
it; ``commands.errors.classify`` turns it into exit 2 ``usage``, the code
argparse misuse and the CLI's own flag refusals already use.
"""

from __future__ import annotations


class UsageError(ValueError):
    """Flags or arguments that cannot be honoured together."""


__all__ = ["UsageError"]
