"""Convenience runner so the CLI can be executed directly from the repo root."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from lgpd_anonymizer.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
