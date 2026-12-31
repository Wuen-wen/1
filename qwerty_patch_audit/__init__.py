"""Qwerty Patch Audit: security advisory fix-patch classification and coverage checking."""

__version__ = "1.8.0"
__all__ = ["__version__", "QwertyPatchAuditor"]


def __getattr__(name):
    if name == "QwertyPatchAuditor":
        from .pipeline import QwertyPatchAuditor
        return QwertyPatchAuditor
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
