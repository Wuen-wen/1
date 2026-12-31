"""Qwerty Patch Audit: security advisory fix-patch classification and coverage checking."""

__version__ = "0.1.0"
__all__ = ["__version__", "QwertyPatchAuditor"]


class QwertyPatchAuditor:
    """Top-level facade (skeleton, expanded in later iterations)."""

    version = __version__

    def __init__(self, config=None):
        self.config = config
