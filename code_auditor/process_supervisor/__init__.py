from __future__ import annotations

import sys

if sys.platform == "win32":
    from .windows import ProcessJob
else:
    from .posix import ProcessJob

__all__ = ["ProcessJob"]
