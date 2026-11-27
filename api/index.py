"""Vercel serverless ASGI entrypoint for SlopGuard Web Console."""

from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("SLOPGUARD_PUBLIC_MODE", "1")

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from slopguard.server import create_app  # noqa: E402

app = create_app(default_workspace=ROOT, public_mode=True)
