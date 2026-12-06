"""Bubu Studio — License Server (owner-run).

Run:  python server.py   (listens on port 8770)
First run asks you to create the owner username + password in the browser.
Keys are stored hashed (SHA-256). Activation tokens are HMAC-signed.

Database: set DATABASE_URL (PostgreSQL connection string, e.g. from Neon or
Supabase) for permanent online storage; without it, a local SQLite file
(licenses.db) is used. Set LICENSE_SECRET to pin the token-signing secret.
Online hosting: Render (python server.py) or Vercel serverless (api/index.py
exports this module's `app`; DATABASE_URL is required there).
"""
import os, sys, json, sqlite3, hashlib, hmac, secrets, string, time
from datetime import datetime, timedelta
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, HTMLResponse
import uvicorn

# Frozen (PyInstaller): DB/secret live next to the exe; admin.html is bundled.
if getattr(sys, "frozen", False):
    BASE = os.path.dirname(os.path.abspath(sys.executable))
    RES = getattr(sys, "_MEIPASS", BASE)
else:
    BASE = os.path.dirname(os.path.abspath(__file__))
    RES = BASE
DB = os.path.join(BASE, "licenses.db")
SECRET_FILE = os.path.join(BASE, "server-secret.txt")
app = FastAPI(title="Bubu Studio License Server")

# ------------------------------------------------------------ database backend
# DATABASE_URL set   -> PostgreSQL (permanent storage for online hosting,
#                       e.g. Render + Neon/Supabase free Postgres).
# DATABASE_URL unset -> SQLite file next to the app (local PC use, unchanged).
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
USE_PG = bool(DATABASE_URL)

def conn():
    if USE_PG:
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(DATABASE_URL, row_factory=dict_row)
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def _translate(sql):
    """SQLite-flavoured SQL -> PostgreSQL SQL (only used when USE_PG)."""
    s = sql.replace("?", "%s")
    if s.startswith("INSERT OR REPLACE INTO server_settings"):
        s = ("INSERT INTO server_settings(key,value) VALUES(%s,%s) "
             "ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value")
    return s

_ID_TABLES = ("owner", "licenses", "devices", "activations", "reports")

def _wants_id(sql):
    s = sql.strip().upper()
    if not s.startswith("INSERT INTO"):
        return False
    rest = s[len("INSERT INTO"):].strip()
    table = rest.split("(")[0].split()[0].lower()
    return table in _ID_TABLES

DDL_SQLITE = [
    "CREATE TABLE IF NOT EXISTS owner(id INTEGER PRIMARY KEY, username TEXT, pw_hash TEXT, salt TEXT)",
    """CREATE TABLE IF NOT EXISTS licenses(
      id INTEGER PRIMARY KEY AUTOINCREMENT, key_hash TEXT UNIQUE, key_hint TEXT,
      name TEXT DEFAULT '', email TEXT DEFAULT '', plan TEXT DEFAULT 'pro',
      status TEXT DEFAULT 'active', max_devices INTEGER DEFAULT 1,
      expires_at TEXT, created_at TEXT, first_seen TEXT, last_seen TEXT,
      videos_made INTEGER DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS devices(
      id INTEGER PRIMARY KEY AUTOINCREMENT, license_id INTEGER,
      fingerprint TEXT, bound_at TEXT, last_seen TEXT,
      app TEXT DEFAULT 'studio')""",
    "CREATE TABLE IF NOT EXISTS attempts(ip TEXT, ts REAL)",
    """CREATE TABLE IF NOT EXISTS activations(
      id INTEGER PRIMARY KEY AUTOINCREMENT, license_id INTEGER, ts TEXT, note TEXT)""",
    """CREATE TABLE IF NOT EXISTS reports(
      id INTEGER PRIMARY KEY AUTOINCREMENT, license_id INTEGER, category TEXT,
      title TEXT, description TEXT, image_path TEXT DEFAULT '', logs TEXT DEFAULT '',
      app_version TEXT DEFAULT '', os_info TEXT DEFAULT '',
      status TEXT DEFAULT 'New', reply TEXT DEFAULT '', created_at TEXT)""",
    "CREATE TABLE IF NOT EXISTS server_settings(key TEXT PRIMARY KEY, value TEXT)",
]

DDL_PG = [
    "CREATE TABLE IF NOT EXISTS owner(id SERIAL PRIMARY KEY, username TEXT, pw_hash TEXT, salt TEXT)",
    """CREATE TABLE IF NOT EXISTS licenses(
      id SERIAL PRIMARY KEY, key_hash TEXT UNIQUE, key_hint TEXT,
      name TEXT DEFAULT '', email TEXT DEFAULT '', plan TEXT DEFAULT 'pro',
      status TEXT DEFAULT 'active', max_devices INTEGER DEFAULT 1,
      expires_at TEXT, created_at TEXT, first_seen TEXT, last_seen TEXT,
      videos_made INTEGER DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS devices(
      id SERIAL PRIMARY KEY, license_id INTEGER,
      fingerprint TEXT, bound_at TEXT, last_seen TEXT,
      app TEXT DEFAULT 'studio')""",
    "CREATE TABLE IF NOT EXISTS attempts(ip TEXT, ts DOUBLE PRECISION)",
    """CREATE TABLE IF NOT EXISTS activations(
      id SERIAL PRIMARY KEY, license_id INTEGER, ts TEXT, note TEXT)""",
    """CREATE TABLE IF NOT EXISTS reports(
      id SERIAL PRIMARY KEY, license_id INTEGER, category TEXT,
      title TEXT, description TEXT, image_path TEXT DEFAULT '', logs TEXT DEFAULT '',
      app_version TEXT DEFAULT '', os_info TEXT DEFAULT '',
      status TEXT DEFAULT 'New', reply TEXT DEFAULT '', created_at TEXT)""",
    "CREATE TABLE IF NOT EXISTS server_settings(key TEXT PRIMARY KEY, value TEXT)",
]

def init():
    with conn() as c:
        for stmt in (DDL_PG if USE_PG else DDL_SQLITE):
            c.execute(stmt)
        c.commit()
    # Migration: devices.app (one key unlocks Bubu Studio + Bubu2 on the
    # same PC; the device limit is counted per app). Existing rows are
    # Bubu Studio devices, hence DEFAULT 'studio'.
    if USE_PG:
        q("ALTER TABLE devices ADD COLUMN IF NOT EXISTS app TEXT DEFAULT 'studio'")
    else:
        try:
            q("ALTER TABLE devices ADD COLUMN app TEXT DEFAULT 'studio'")
        except Exception:
            pass  # column already exists
    print("License server database:", "PostgreSQL (DATABASE_URL)" if USE_PG else "SQLite (licenses.db)")

def q(sql, args=()):
    if USE_PG:
        with conn() as c:
            cur = c.execute(_translate(sql), args)
            rows = cur.fetchall() if cur.description else []
            c.commit()
            return [dict(r) for r in rows]
    with conn() as c:
        rows = [dict(r) for r in c.execute(sql, args).fetchall()]
        c.commit()
        return rows

def one(sql, args=()):
    r = q(sql, args)
    return r[0] if r else None

def ex(sql, args=()):
    if USE_PG:
        with conn() as c:
            if _wants_id(sql):
                cur = c.execute(_translate(sql) + " RETURNING id", args)
                row = cur.fetchone()
                c.commit()
                return row["id"] if row else None
            c.execute(_translate(sql), args)
            c.commit()
            return None
    with conn() as c:
        cur = c.execute(sql, args)
        c.commit()
        return cur.lastrowid

_secret_cache = None

def secret():
    """Token-signing secret. Priority: LICENSE_SECRET env var; then (Postgres
    mode) a value stored in the database so it survives host restarts; then
    (local mode) the server-secret.txt file next to the app, as before."""
    global _secret_cache
    if _secret_cache:
        return _secret_cache
    env = os.environ.get("LICENSE_SECRET", "").strip()
    if env:
        _secret_cache = env
        return env
    if USE_PG:
        r = one("SELECT value FROM server_settings WHERE key=?", ("server_secret",))
        if r and r["value"]:
            _secret_cache = r["value"]
            return _secret_cache
        s = secrets.token_hex(32)
        ex("INSERT OR REPLACE INTO server_settings(key,value) VALUES(?,?)", ("server_secret", s))
        _secret_cache = s
        return s
    if os.path.exists(SECRET_FILE):
        _secret_cache = open(SECRET_FILE).read().strip()
        return _secret_cache
    s = secrets.token_hex(32)
    open(SECRET_FILE, "w").write(s)
    _secret_cache = s
    return s

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

# ------------------------------------------------------------ crypto helpers
def hash_key(key):
    return hashlib.sha256(key.strip().upper().encode()).hexdigest()

def make_key():
    alpha = string.ascii_uppercase + string.digits
    groups = ["BUBU"] + ["".join(secrets.choice(alpha) for _ in range(4)) for _ in range(2)]
    body = "".join(groups)
    check = hashlib.sha256(body.encode()).hexdigest()[:2].upper()
    groups.append(check + "".join(secrets.choice(alpha) for _ in range(2)))
    return "-".join(groups)

def pw_hash(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200_000).hex()

def sign_token(payload):
    body = json.dumps(payload, sort_keys=True).encode()
    sig = hmac.new(secret().encode(), body, hashlib.sha256).hexdigest()
    import base64
    return base64.urlsafe_b64encode(body).decode() + "." + sig

def verify_token(token):
    try:
        import base64
        b64, sig = token.split(".")
        body = base64.urlsafe_b64decode(b64.encode())
        good = hmac.new(secret().encode(), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(good, sig):
            return None
        return json.loads(body)
    except Exception:
        return None

def rate_limited(ip):
    t = time.time()
    ex("DELETE FROM attempts WHERE ts<?", (t - 3600,))
    n = one("SELECT COUNT(*) c FROM attempts WHERE ip=?", (ip,))["c"]
    ex("INSERT INTO attempts(ip,ts) VALUES(?,?)", (ip, t))
    return n >= 20

def err(msg, code=400):
    return JSONResponse({"error": msg}, status_code=code)

# ------------------------------------------------------------ owner auth
# Owner sessions are HMAC-signed tokens (stateless), not an in-memory dict,
# so they survive restarts and work on serverless hosts (Vercel) where
# consecutive requests may land on different instances.
def owner_row():
    return one("SELECT * FROM owner LIMIT 1")

def require_owner(req):
    payload = verify_token(req.headers.get("x-owner-token", ""))
    return bool(payload and payload.get("role") == "owner"
                and payload.get("exp", "") > now())

@app.get("/api/owner/status")
def owner_status():
    return {"setup_done": owner_row() is not None}

@app.post("/api/owner/setup")
async def owner_setup(req: Request):
    if owner_row():
        return err("Owner already set up")
    b = await req.json()
    salt = secrets.token_hex(16)
    ex("INSERT INTO owner(username,pw_hash,salt) VALUES(?,?,?)",
       (b["username"], pw_hash(b["password"], salt), salt))
    return {"ok": True}

@app.post("/api/owner/login")
async def owner_login(req: Request):
    b = await req.json()
    o = owner_row()
    if not o or o["username"] != b.get("username") or \
            not hmac.compare_digest(pw_hash(b.get("password", ""), o["salt"]), o["pw_hash"]):
        return err("Wrong username or password", 401)
    tok = sign_token({"role": "owner", "user": o["username"],
                      "exp": (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")})
    return {"token": tok}

# ------------------------------------------------------------ admin
@app.get("/api/admin/dashboard")
def dashboard(req: Request):
    if not require_owner(req):
        return err("login required", 401)
    total = one("SELECT COUNT(*) c FROM licenses")["c"]
    active = one("SELECT COUNT(*) c FROM licenses WHERE status='active'")["c"]
    blocked = one("SELECT COUNT(*) c FROM licenses WHERE status='blocked'")["c"]
    videos = int(one("SELECT COALESCE(SUM(videos_made),0) v FROM licenses")["v"] or 0)
    recent = q("SELECT a.ts, a.note, l.key_hint FROM activations a JOIN licenses l ON l.id=a.license_id ORDER BY a.id DESC LIMIT 10")
    return {"total_users": total, "active": active, "blocked": blocked,
            "videos_produced": videos, "recent_activations": recent}

@app.get("/api/admin/users")
def users(req: Request):
    if not require_owner(req):
        return err("login required", 401)
    rows = q("SELECT * FROM licenses ORDER BY id DESC")
    for r in rows:
        r.pop("key_hash", None)
        r["devices"] = q("SELECT fingerprint,bound_at,last_seen,app FROM devices WHERE license_id=?", (r["id"],))
        if r["expires_at"] and r["expires_at"] < now() and r["status"] == "active":
            r["status"] = "expired"
    return rows

@app.post("/api/admin/generate")
async def generate(req: Request):
    if not require_owner(req):
        return err("login required", 401)
    b = await req.json()
    count = min(100, int(b.get("count", 1)))
    plan = b.get("plan", "pro")
    days = {"trial": 7, "monthly": 30, "yearly": 365, "lifetime": None}.get(plan, 30)
    expires = (datetime.now() + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S") if days else None
    keys = []
    for _ in range(count):
        k = make_key()
        ex("INSERT INTO licenses(key_hash,key_hint,name,email,plan,max_devices,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?)",
           (hash_key(k), k[-4:], b.get("name", ""), b.get("email", ""), plan,
            int(b.get("max_devices", 1)), expires, now()))
        keys.append(k)
    return {"keys": keys}

@app.post("/api/admin/user/{lid}/{action}")
async def user_action(lid: int, action: str, req: Request):
    if not require_owner(req):
        return err("login required", 401)
    b = await req.json()
    if action == "block":
        ex("UPDATE licenses SET status='blocked' WHERE id=?", (lid,))
    elif action == "unblock":
        ex("UPDATE licenses SET status='active' WHERE id=?", (lid,))
    elif action == "remove":
        ex("DELETE FROM devices WHERE license_id=?", (lid,))
        ex("DELETE FROM licenses WHERE id=?", (lid,))
    elif action == "reset-devices":
        ex("DELETE FROM devices WHERE license_id=?", (lid,))
    elif action == "extend":
        days = int(b.get("days", 30))
        lic = one("SELECT expires_at FROM licenses WHERE id=?", (lid,))
        base = datetime.strptime(lic["expires_at"], "%Y-%m-%d %H:%M:%S") if lic["expires_at"] else datetime.now()
        ex("UPDATE licenses SET expires_at=?, status='active' WHERE id=?",
           ((base + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S"), lid))
    elif action == "plan":
        ex("UPDATE licenses SET plan=? WHERE id=?", (b.get("plan", "pro"), lid))
    elif action == "edit":
        ex("UPDATE licenses SET name=?, email=?, max_devices=? WHERE id=?",
           (b.get("name", ""), b.get("email", ""), int(b.get("max_devices", 1)), lid))
    else:
        return err("unknown action")
    return {"ok": True}

# ------------------------------------------------------------ client endpoints
def lic_status(lic):
    if not lic:
        return "not_found"
    if lic["status"] == "blocked":
        return "blocked"
    if lic["expires_at"] and lic["expires_at"] < now():
        return "expired"
    return "active"

@app.post("/activate")
async def activate(req: Request):
    ip = req.client.host if req.client else "?"
    if rate_limited(ip):
        return err("Too many attempts. Try again later.", 429)
    b = await req.json()
    lic = one("SELECT * FROM licenses WHERE key_hash=?", (hash_key(b.get("key", "")),))
    st = lic_status(lic)
    if st != "active":
        return err({"not_found": "License key not found", "blocked": "Your license was blocked by the owner. Contact the owner.",
                    "expired": "Your license has expired. Contact the owner."}[st], 403)
    fp = b.get("fingerprint", "")
    # One key unlocks every app (Bubu Studio + Bubu2); the device limit
    # is counted per app, so the same PC can use both apps with one key.
    app_name = str(b.get("app") or "studio").strip() or "studio"
    dev = one("SELECT * FROM devices WHERE license_id=? AND fingerprint=? AND app=?",
              (lic["id"], fp, app_name))
    if not dev:
        count = one("SELECT COUNT(*) c FROM devices WHERE license_id=? AND app=?",
                    (lic["id"], app_name))["c"]
        if count >= lic["max_devices"]:
            return err("This key is already used on another device. Ask the owner to reset devices.", 403)
        ex("INSERT INTO devices(license_id,fingerprint,bound_at,last_seen,app) VALUES(?,?,?,?,?)",
           (lic["id"], fp, now(), now(), app_name))
    ex("UPDATE licenses SET first_seen=COALESCE(first_seen,?), last_seen=? WHERE id=?", (now(), now(), lic["id"]))
    ex("INSERT INTO activations(license_id,ts,note) VALUES(?,?,?)",
       (lic["id"], now(), "activated" if app_name == "studio" else f"activated:{app_name}"))
    token = sign_token({"lid": lic["id"], "fp": fp, "plan": lic["plan"], "app": app_name,
                        "exp": lic["expires_at"], "iat": now()})
    return {"token": token, "plan": lic["plan"], "expires_at": lic["expires_at"]}

@app.post("/validate")
async def validate(req: Request):
    b = await req.json()
    payload = verify_token(b.get("token", ""))
    if not payload:
        return err("Invalid activation", 403)
    lic = one("SELECT * FROM licenses WHERE id=?", (payload["lid"],))
    st = lic_status(lic)
    if st != "active":
        return err({"not_found": "License removed by the owner. Contact the owner.",
                    "blocked": "Your license was blocked by the owner. Contact the owner.",
                    "expired": "Your license has expired. Contact the owner."}[st], 403)
    ex("UPDATE licenses SET last_seen=? WHERE id=?", (now(), lic["id"]))
    app_name = payload.get("app") or str(b.get("app") or "studio").strip() or "studio"
    ex("UPDATE devices SET last_seen=? WHERE license_id=? AND fingerprint=? AND app=?",
       (now(), lic["id"], payload["fp"], app_name))
    return {"ok": True, "plan": lic["plan"], "expires_at": lic["expires_at"]}

@app.post("/heartbeat")
async def heartbeat(req: Request):
    b = await req.json()
    payload = verify_token(b.get("token", ""))
    if not payload:
        return err("Invalid activation", 403)
    ex("UPDATE licenses SET videos_made=?, last_seen=? WHERE id=?",
       (int(b.get("videos_made", 0)), now(), payload["lid"]))
    return {"ok": True}

# ------------------------------------------------------------ support + contact config
def sget(key, default=""):
    r = one("SELECT value FROM server_settings WHERE key=?", (key,))
    return r["value"] if r else default

@app.get("/config")
def public_config():
    return {"whatsapp": sget("whatsapp", ""), "telegram": sget("telegram", ""),
            "app_name": "Bubu Studio by Ijaz Ahmed"}

@app.post("/api/admin/settings")
async def admin_settings(req: Request):
    if not require_owner(req):
        return err("login required", 401)
    b = await req.json()
    for k in ("whatsapp", "telegram"):
        if k in b:
            ex("INSERT OR REPLACE INTO server_settings(key,value) VALUES(?,?)", (k, b[k]))
    return {"ok": True}

def _img_dir():
    """Support-report images: next to the app locally; /tmp on serverless
    hosts (Vercel) where the app filesystem is read-only. Images stored in
    /tmp do not persist across serverless restarts — text reports do."""
    for d in (os.path.join(BASE, "support-images"), "/tmp/bubu-support-images"):
        try:
            os.makedirs(d, exist_ok=True)
            return d
        except OSError:
            continue
    return None

@app.post("/support/report")
async def support_report(req: Request):
    form = await req.form()
    payload = verify_token(form.get("token", ""))
    if not payload:
        return err("Invalid activation", 403)
    img_path = ""
    f = form.get("image")
    if f is not None and getattr(f, "filename", ""):
        data = await f.read()
        if len(data) > 5 * 1024 * 1024:
            return err("Image too large (max 5MB)")
        ext = os.path.splitext(f.filename)[1][:6] or ".jpg"
        name = f"report-{payload['lid']}-{int(time.time())}{ext}"
        d = _img_dir()
        if d:
            try:
                with open(os.path.join(d, name), "wb") as fh:
                    fh.write(data)
                img_path = name
            except OSError:
                img_path = ""  # report still saves; image is best-effort
    rid = ex("INSERT INTO reports(license_id,category,title,description,image_path,logs,app_version,os_info,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
             (payload["lid"], form.get("category", "Other"), form.get("title", ""),
              form.get("description", ""), img_path, form.get("logs", ""),
              form.get("app_version", ""), form.get("os_info", ""), now()))
    return {"ok": True, "report_id": rid}

@app.get("/support/my-reports")
def my_reports(token: str = ""):
    payload = verify_token(token)
    if not payload:
        return err("Invalid activation", 403)
    return q("SELECT id,category,title,description,status,reply,created_at FROM reports WHERE license_id=? ORDER BY id DESC",
             (payload["lid"],))

@app.get("/api/admin/reports")
def admin_reports(req: Request):
    if not require_owner(req):
        return err("login required", 401)
    rows = q("SELECT r.*, l.name, l.email, l.key_hint FROM reports r JOIN licenses l ON l.id=r.license_id ORDER BY r.id DESC")
    return rows

@app.post("/api/admin/report/{rid}")
async def admin_report_update(rid: int, req: Request):
    if not require_owner(req):
        return err("login required", 401)
    b = await req.json()
    if b.get("delete"):
        ex("DELETE FROM reports WHERE id=?", (rid,))
        return {"ok": True}
    ex("UPDATE reports SET status=?, reply=? WHERE id=?",
       (b.get("status", "Seen"), b.get("reply", ""), rid))
    return {"ok": True}

@app.get("/support/image/{name}")
def support_image(name: str, req: Request):
    from fastapi.responses import FileResponse
    base = os.path.basename(name)
    for d in (os.path.join(BASE, "support-images"), "/tmp/bubu-support-images"):
        p = os.path.join(d, base)
        if os.path.exists(p):
            return FileResponse(p)
    return err("not found", 404)

@app.get("/")
def admin_page():
    return HTMLResponse(open(os.path.join(RES, "admin.html"), encoding="utf-8").read())

# --- Vercel path fix: strip the function-path prefix ("/api/index/...") ---
# Vercel routes backend-framework requests using the rewritten destination
# path, so the ASGI scope path arrives as "/api/index/<original>". Strip
# the prefix so the routes above match. Harmless locally (no prefix there).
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

init()

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("LICENSE_PORT", "8770")))
