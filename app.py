import os, shutil, subprocess, uuid, zipfile, secrets, sqlite3, hashlib, hmac, time, re
from pathlib import Path, PurePosixPath
from fastapi import FastAPI, UploadFile, File, HTTPException, Depends
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

ROOT = Path(os.getenv("WORK_DIR", "./work")).resolve()
ROOT.mkdir(parents=True, exist_ok=True)
DB = ROOT / "accounts.db"
security = HTTPBasic()
app = FastAPI(title="APK Control Center")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS app_users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS app_tokens(
            token_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS rebuilt_apps(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            package_name TEXT,
            version_name TEXT,
            file_path TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )""")
init_db()

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 240000)
    return salt.hex() + "$" + digest.hex()

def check_password(password, stored):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 240000)
        return hmac.compare_digest(actual.hex(), digest_hex)
    except Exception:
        return False

LIBRARY = ROOT / "app-library"
LIBRARY.mkdir(parents=True, exist_ok=True)

def apk_metadata(apk_path):
    package_name, version_name = "", ""
    try:
        output = subprocess.run(["aapt", "dump", "badging", str(apk_path)],
                                capture_output=True, text=True, timeout=30).stdout
        for line in output.splitlines():
            if line.startswith("package:"):
                m = re.search(r"name='([^']*)'", line)
                v = re.search(r"versionName='([^']*)'", line)
                if m: package_name = m.group(1)
                if v: version_name = v.group(1)
                break
    except Exception:
        pass
    return package_name, version_name

def require_login(credentials: HTTPBasicCredentials = Depends(security)):
    expected_user = os.getenv("DASHBOARD_USER", "admin")
    expected_pass = os.getenv("APK_DASHBOARD_PASSWORD")
    if not expected_pass:
        raise HTTPException(503, "Set APK_DASHBOARD_PASSWORD in deployment environment")
    if not (secrets.compare_digest(credentials.username, expected_user) and secrets.compare_digest(credentials.password, expected_pass)):
        raise HTTPException(401, "ভুল ইউজারনেম বা পাসওয়ার্ড", headers={"WWW-Authenticate": "Basic"})
    return credentials.username

app.mount("/static", StaticFiles(directory="static"), name="static")

def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if p.returncode:
        raise HTTPException(400, (p.stderr or p.stdout or "Command failed")[-4000:])
    return p.stdout

def safe_extract(zf, dest):
    dest = dest.resolve()
    for info in zf.infolist():
        p = PurePosixPath(info.filename.replace("\\", "/"))
        if p.is_absolute() or ".." in p.parts:
            continue
        target = (dest / Path(*p.parts)).resolve()
        if dest not in target.parents and target != dest:
            continue
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)

@app.get("/")
def home(user: str = Depends(require_login)):
    return FileResponse("static/index.html")

class AccountInput(BaseModel):
    username: str
    password: str

@app.get("/api/accounts")
def list_accounts(user: str = Depends(require_login)):
    with db() as con:
        rows = con.execute("SELECT id, username, created_at FROM app_users ORDER BY id DESC").fetchall()
    return {"accounts": [dict(r) for r in rows]}

@app.post("/api/accounts")
def create_account(payload: AccountInput, user: str = Depends(require_login)):
    username, password = payload.username.strip(), payload.password
    if len(username) < 3 or len(username) > 64:
        raise HTTPException(400, "Username 3-64 অক্ষরের হতে হবে")
    if len(password) < 8:
        raise HTTPException(400, "Password কমপক্ষে 8 অক্ষরের হতে হবে")
    try:
        with db() as con:
            con.execute("INSERT INTO app_users(username,password_hash,created_at) VALUES(?,?,?)",
                        (username, hash_password(password), int(time.time())))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "এই Username আগে থেকেই আছে")
    return {"ok": True, "username": username}

@app.put("/api/accounts/{account_id}")
def update_account(account_id: int, payload: AccountInput, user: str = Depends(require_login)):
    username, password = payload.username.strip(), payload.password
    if len(username) < 3 or len(username) > 64 or len(password) < 8:
        raise HTTPException(400, "Username 3-64 অক্ষর এবং Password কমপক্ষে 8 অক্ষর হতে হবে")
    with db() as con:
        row = con.execute("SELECT id FROM app_users WHERE id=?", (account_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Account পাওয়া যায়নি")
        try:
            con.execute("UPDATE app_users SET username=?,password_hash=? WHERE id=?",
                        (username, hash_password(password), account_id))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "এই Username আগে থেকেই আছে")
    return {"ok": True}

@app.delete("/api/accounts/{account_id}")
def delete_account(account_id: int, user: str = Depends(require_login)):
    with db() as con:
        cur = con.execute("DELETE FROM app_users WHERE id=?", (account_id,))
        if cur.rowcount == 0:
            raise HTTPException(404, "Account পাওয়া যায়নি")
        con.execute("DELETE FROM app_tokens WHERE username NOT IN (SELECT username FROM app_users)")
    return {"ok": True}

@app.post("/api/app/login")
def app_login(payload: AccountInput):
    username = payload.username.strip()
    with db() as con:
        row = con.execute("SELECT password_hash FROM app_users WHERE username=?", (username,)).fetchone()
        if not row or not check_password(payload.password, row["password_hash"]):
            raise HTTPException(401, "ভুল Username অথবা Password")
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        expiry = int(time.time()) + 86400
        con.execute("INSERT INTO app_tokens(token_hash,username,expires_at) VALUES(?,?,?)",
                    (token_hash, username, expiry))
    return {"ok": True, "token": token, "token_type": "Bearer", "expires_in": 86400}

@app.get("/api/app/me")
def app_me(authorization: str = ""):
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer token প্রয়োজন")
    token = authorization[7:].strip()
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as con:
        row = con.execute("SELECT username,expires_at FROM app_tokens WHERE token_hash=?", (token_hash,)).fetchone()
        if not row or row["expires_at"] < int(time.time()):
            raise HTTPException(401, "Token invalid বা expired")
    return {"ok": True, "username": row["username"]}

@app.post("/api/upload")
async def upload(file: UploadFile = File(...), user: str = Depends(require_login)):
    name = file.filename or "upload"
    ext = Path(name.lower()).suffix
    if ext not in (".apk", ".apks", ".xapk"):
        raise HTTPException(400, "শুধু .apk, .apks অথবা .xapk ফাইল আপলোড করুন")
    job = uuid.uuid4().hex[:12]
    folder = ROOT / job
    folder.mkdir()
    saved = folder / ("upload" + ext)
    with saved.open("wb") as dst:
        shutil.copyfileobj(file.file, dst)
    if ext == ".apk":
        try:
            with zipfile.ZipFile(saved) as z:
                entries = z.namelist()
        except zipfile.BadZipFile:
            shutil.rmtree(folder, ignore_errors=True)
            raise HTTPException(400, "Invalid APK archive")
        source, candidates, kind = saved, [name], "single APK"
    else:
        extracted = folder / "bundle"
        extracted.mkdir()
        try:
            with zipfile.ZipFile(saved) as z:
                entries = z.namelist()
                safe_extract(z, extracted)
        except zipfile.BadZipFile:
            shutil.rmtree(folder, ignore_errors=True)
            raise HTTPException(400, "Invalid APKS/XAPK archive")
        apks = sorted([p for p in extracted.rglob("*.apk") if p.is_file()],
                      key=lambda p: (p.name.lower() != "base.apk", len(p.parts), p.name.lower()))
        if not apks:
            shutil.rmtree(folder, ignore_errors=True)
            raise HTTPException(400, "Bundle-এর ভিতরে কোনো APK পাওয়া যায়নি")
        source = apks[0]
        candidates = [str(p.relative_to(extracted)) for p in apks]
        kind = "APKS split bundle" if ext == ".apks" else "XAPK split bundle"
    decoded = folder / "decoded"
    run(["apktool", "d", "-f", str(source), "-o", str(decoded)])
    manifest = decoded / "AndroidManifest.xml"
    files = [str(p.relative_to(decoded)) for p in decoded.rglob("*") if p.is_file()][:3000]
    return {"job": job, "filename": name, "bundle_type": kind, "apk_parts": candidates,
            "entries": len(entries), "manifest": manifest.read_text(errors="replace") if manifest.exists() else "",
            "files": files, "notice": ("Single APK: Text Editor, Image/Asset Replace এবং Rebuild সুবিধা প্রস্তুত।" if ext == ".apk" else "Split APK/XAPK: ফাইল দেখা ও নির্বাচিত base APK decode করা হয়েছে; সম্পূর্ণ split rebuild সমর্থিত নয়।") }

@app.get("/api/apps")
def list_rebuilt_apps(user: str = Depends(require_login)):
    with db() as con:
        rows = con.execute("""SELECT id,filename,package_name,version_name,created_at
                              FROM rebuilt_apps ORDER BY id DESC""").fetchall()
    return {"apps": [dict(r) for r in rows]}

@app.get("/api/apps/{app_id}/download")
def download_library_app(app_id: int, user: str = Depends(require_login)):
    with db() as con:
        row = con.execute("SELECT filename,file_path FROM rebuilt_apps WHERE id=?", (app_id,)).fetchone()
    if not row:
        raise HTTPException(404, "App পাওয়া যায়নি")
    path = Path(row["file_path"])
    if not path.is_file():
        raise HTTPException(404, "সার্ভারে APK ফাইল পাওয়া যায়নি")
    return FileResponse(path, filename=row["filename"], media_type="application/vnd.android.package-archive")

@app.delete("/api/apps/{app_id}")
def delete_library_app(app_id: int, user: str = Depends(require_login)):
    with db() as con:
        row = con.execute("SELECT file_path FROM rebuilt_apps WHERE id=?", (app_id,)).fetchone()
        if not row:
            raise HTTPException(404, "App পাওয়া যায়নি")
        con.execute("DELETE FROM rebuilt_apps WHERE id=?", (app_id,))
    try:
        Path(row["file_path"]).unlink(missing_ok=True)
    except Exception:
        pass
    return {"ok": True}

TEXT_EXTENSIONS = {".xml", ".txt", ".json", ".html", ".htm", ".css", ".js", ".smali", ".properties", ".yml", ".yaml", ".gradle", ".cfg", ".ini", ".md", ".csv"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg"}

def is_valid_text_file(target: Path) -> bool:
    # Extension allow-list plus strict UTF-8 and NUL-byte checks prevents binary data
    # (including compiled resources and DEX files) from being treated as editable text.
    if target.suffix.lower() not in TEXT_EXTENSIONS or target.name.lower().endswith(".9.png"):
        return False
    try:
        data = target.read_bytes()
        if len(data) > 2_000_000 or b"\x00" in data:
            return False
        data.decode("utf-8")
        return True
    except (OSError, UnicodeDecodeError):
        return False

def decoded_target(job: str, path: str):
    decoded = (ROOT / job / "decoded").resolve()
    target = (decoded / path).resolve()
    if decoded not in target.parents or not target.is_file():
        raise HTTPException(404, "File not found")
    return target

@app.get("/api/{job}/file")
def read_file(job: str, path: str, user: str = Depends(require_login)):
    target = decoded_target(job, path)
    if target.stat().st_size > 2_000_000:
        raise HTTPException(413, "ফাইলটি ২ MB-এর বেশি; Download বা Replace ব্যবহার করুন")
    if not is_valid_text_file(target):
        raise HTTPException(415, "এটি সম্পাদনাযোগ্য Text ফাইল নয়। Binary ফাইল Text হিসেবে খোলা যাবে না; Download বা Replace ব্যবহার করুন।")
    return {"path": path, "content": target.read_text(encoding="utf-8"), "size": target.stat().st_size}

@app.get("/api/{job}/raw")
def raw_file(job: str, path: str, user: str = Depends(require_login)):
    target = decoded_target(job, path)
    return FileResponse(target, filename=target.name)

@app.post("/api/{job}/replace")
async def replace_file(job: str, path: str, file: UploadFile = File(...), user: str = Depends(require_login)):
    target = decoded_target(job, path)
    data = await file.read()
    if len(data) > 25 * 1024 * 1024:
        raise HTTPException(413, "একটি ফাইল সর্বোচ্চ ২৫ MB হতে পারবে")
    target.write_bytes(data)
    return {"ok": True, "path": path, "size": len(data), "message": "ফাইল Replace হয়েছে"}

@app.post("/api/{job}/text")
async def save_text(job: str, payload: dict, user: str = Depends(require_login)):
    decoded = ROOT / job / "decoded"
    path = str(payload.get("path", ""))
    target = (decoded / path).resolve()
    if decoded not in target.parents or not target.is_file():
        raise HTTPException(404, "File not found")
    if target.stat().st_size > 2_000_000:
        raise HTTPException(413, "File too large")
    if not is_valid_text_file(target):
        raise HTTPException(415, "এটি সম্পাদনাযোগ্য Text ফাইল নয়; Replace ব্যবহার করুন।")
    content = str(payload.get("content", ""))
    if "\x00" in content:
        raise HTTPException(400, "Text-এ NUL byte থাকতে পারবে না।")
    target.write_text(content, encoding="utf-8")
    return {"ok": True}

@app.post("/api/{job}/build")
def build(job: str, user: str = Depends(require_login)):
    folder, decoded = ROOT / job, ROOT / job / "decoded"
    if not decoded.exists():
        raise HTTPException(404, "Unknown project")
    if (folder / "upload.apks").exists() or (folder / "upload.xapk").exists():
        raise HTTPException(501, "Split APK/XAPK-এর সম্পূর্ণ rebuild এখনো সমর্থিত নয়।")
    unsigned = folder / "rebuilt-unsigned.apk"
    run(["apktool", "b", str(decoded), "-o", str(unsigned)])
    keystore = Path(os.getenv("APK_KEYSTORE", "/opt/keys/release.jks"))
    if not keystore.exists():
        raise HTTPException(500, "Keystore কনফিগার করা হয়নি।")
    alias, password = os.getenv("APK_KEY_ALIAS", ""), os.getenv("APK_KEY_PASSWORD", "")
    if not alias or not password:
        raise HTTPException(500, "Signing alias/password কনফিগার করা হয়নি।")
    signed = folder / "rebuilt-signed.apk"
    run(["apksigner", "sign", "--ks", str(keystore), "--ks-key-alias", alias,
         "--ks-pass", f"pass:{password}", "--key-pass", f"pass:{password}",
         "--out", str(signed), str(unsigned)])
    # Keep a server-side copy of every successful rebuild.
    original_name = (folder / "upload.apk").name
    package_name, version_name = apk_metadata(signed)
    stored_name = f"{job}-rebuilt.apk"
    stored_path = LIBRARY / stored_name
    shutil.copy2(signed, stored_path)
    with db() as con:
        con.execute("""INSERT INTO rebuilt_apps(filename,package_name,version_name,file_path,created_at)
                       VALUES(?,?,?,?,?)""",
                    (stored_name, package_name, version_name, str(stored_path), int(time.time())))
    return {"download": f"/api/{job}/download", "saved_to_library": True,
            "library_filename": stored_name, "package_name": package_name,
            "version_name": version_name}

@app.get("/api/{job}/download")
def download(job: str, user: str = Depends(require_login)):
    p = ROOT / job / "rebuilt-signed.apk"
    if not p.exists():
        raise HTTPException(404, "আগে Build করুন")
    return FileResponse(p, filename="modified.apk", media_type="application/vnd.android.package-archive")
