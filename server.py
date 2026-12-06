# --- Vercel path fix ---
class _VercelPathFix:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope.get("type") in ("http", "websocket"):
            path = scope.get("path", "") or ""
            for prefix in ("/api/index.py", "/api/index"):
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

app = _VercelPathFix(app)
