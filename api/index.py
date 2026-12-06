import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server import app as _server_app

_PREFIXES = ("/api/index.py", "/api/index")


class _PathFix:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope.get("type") in ("http", "websocket"):
            path = scope.get("path", "") or ""
            for prefix in _PREFIXES:
                if path == prefix:
                    scope = dict(scope)
                    scope["path"] = "/"
                    scope["raw_path"] = b"/"
                    break
                if path.startswith(prefix + "/"):
                    scope = dict(scope)
                    new_path = path[len(prefix):]
                    scope["path"] = new_path
                    scope["raw_path"] = new_path.encode("utf-8", "ignore")
                    break
        await self.inner(scope, receive, send)


app = _PathFix(_server_app)

__all__ = ["app"]
