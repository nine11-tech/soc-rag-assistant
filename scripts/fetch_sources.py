#!/usr/bin/env python3
"""Fetch or verify pinned datasets using the repository source manifests."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


if __name__ == "__main__":
    from knowledge_base.sources import main

    raise SystemExit(main())
