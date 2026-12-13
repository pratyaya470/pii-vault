"""WSGI entrypoint for production servers (Gunicorn, Render, Railway, Docker)."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from pii_vault.api import create_app  # noqa: E402

app = create_app()
