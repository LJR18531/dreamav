"""允许 ``python -m dreamav`` 直接使用。"""

from __future__ import annotations

import sys

from .cli.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
