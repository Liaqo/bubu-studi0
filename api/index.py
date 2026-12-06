"""Vercel serverless entry point for the Bubu Studio License Server.

Vercel's Python runtime serves the ASGI ``app`` exported here (no Mangum or
other adapter needed). The repository root is added to ``sys.path`` so the
``server`` module at the root is importable; ``server.py`` and ``admin.html``
are shipped into the function via ``includeFiles`` in vercel.json.

Requires the DATABASE_URL environment variable (Neon PostgreSQL) — the
serverless filesystem is read-only, so the local SQLite fallback cannot be
used on Vercel.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server import app  # noqa: E402

__all__ = ["app"]
