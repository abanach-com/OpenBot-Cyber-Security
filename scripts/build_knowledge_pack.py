# SPDX-License-Identifier: MIT
"""Build the defensive knowledge index from local official snapshots."""

import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from knowledge.import_official import main

if __name__ == "__main__":
    raise SystemExit(main())
