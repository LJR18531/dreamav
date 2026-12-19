"""CLI alias: ``python -m dreamav.partner`` equals ``python -m dreamav.partner.loader``."""
from __future__ import annotations

from .loader import main

if __name__ == "__main__":
    raise SystemExit(main())