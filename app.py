import os, shutil, subprocess, uuid, zipfile, secrets, sqlite3, hashlib, hmac, time, re, xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse
from fastapi import FastAPI, UploadFile, File, HTTPException, Depends, Form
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
# Uploaded signing keys are kept outside the public/static folders.
KEYSTORE_DIR = ROOT / ".private-keystore"
KEYSTORE_DIR.mkdir(parents=True, exist_ok=True)
try:
    KEYSTORE_DIR.chmod(0o700)
except OSError:
    pass
UPLOADED_KEYSTORE = KEYSTORE_DIR / "uploaded-signing-key"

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

class NewAppInput(BaseModel):
    app_name: str
    package_name: str
    version_name: str = "1.0"

@app.get("/api/build-status")
def build_status(user: str = Depends(require_login)):
    # Report actual executable availability; aapt is useful for metadata but is
    # not a hard prerequisite for apktool + apksigner signing.
    tools = {name: shutil.which(name) is not None
             for name in ("java", "apktool", "aapt", "apksigner", "keytool")}
    env_keystore = Path(os.getenv("APK_KEYSTORE", "/opt/keys/release.jks"))
    uploaded = any(KEYSTORE_DIR.glob("uploaded-signing-key.*"))
    configured = uploaded or (env_keystore.is_file() and bool(os.getenv("APK_KEY_ALIAS")))
    required = all(tools[name] for name in ("java", "apktool", "apksigner"))
    ready = required and configured
    missing = [name for name in ("java", "apktool", "apksigner") if not tools[name]]
    if missing:
        message = "Build tool অনুপস্থিত: " + ", ".join(missing)
    elif not configured:
        message = "Build tool পাওয়া গেছে; এখন Keystore Upload/Generate ও Alias/Password প্রয়োজন।"
    else:
        message = "Build ও Sign-এর প্রয়োজনীয় টুল এবং Keystore পাওয়া গেছে।"
    return {"tools": tools, "keystore_configured": configured,
            "uploaded_keystore": uploaded, "ready": ready,
            "can_generate_keystore": tools["keytool"], "message": message}

@app.post("/api/keystore/generate")
def generate_keystore(alias_input: str = Form(...), password_input: str = Form(...), user: str = Depends(require_login)):
    alias = alias_input.strip()
    password = password_input
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", alias):
        raise HTTPException(400, "Alias 1-40 অক্ষরের ইংরেজি অক্ষর, সংখ্যা, dot, underscore বা hyphen হতে হবে")
    if len(password) < 12:
        raise HTTPException(400, "নিরাপত্তার জন্য Password কমপক্ষে 12 অক্ষরের দিন")
    keytool = shutil.which("keytool")
    if not keytool:
        raise HTTPException(503, "সার্ভারে Java keytool নেই। Render build environment-এ JDK/keytool যোগ করতে হবে।")
    target = KEYSTORE_DIR / "uploaded-signing-key.jks"
    if target.exists():
        raise HTTPException(409, "একটি Keystore ইতিমধ্যে আছে। আগে সেটি ব্যাকআপ নিন/সরান; নতুনটি তৈরি করা হয়নি।")
    cmd = [keytool, "-genkeypair", "-v", "-keystore", str(target), "-storetype", "JKS",
           "-storepass", password, "-keypass", password, "-alias", alias,
           "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
           "-dname", "CN=APK Control Center, OU=Apps, O=Personal, L=Unknown, ST=Unknown, C=US"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if proc.returncode:
        try: target.unlink()
        except OSError: pass
        raise HTTPException(400, (proc.stderr or proc.stdout or "Keystore তৈরি হয়নি")[-2000:])
    try: target.chmod(0o600)
    except OSError: pass
    return {"ok": True, "filename": target.name, "alias": alias,
            "message": "নতুন Keystore তৈরি হয়েছে। একই Password Store ও Key Password হিসেবে ব্যবহার হবে। এখনই ফাইলটি Download করে নিরাপদে ব্যাকআপ রাখুন।"}

@app.get("/api/keystore/download")
def download_keystore(user: str = Depends(require_login)):
    target = KEYSTORE_DIR / "uploaded-signing-key.jks"
    if not target.is_file():
        raise HTTPException(404, "Generated Keystore পাওয়া যায়নি")
    return FileResponse(target, filename="release-signing-key.jks", media_type="application/octet-stream")

@app.post("/api/keystore/upload")
def upload_keystore(file: UploadFile = File(...), user: str = Depends(require_login)):
    name = (file.filename or "").lower()
    suffix = Path(name).suffix
    if suffix not in (".jks", ".keystore", ".p12", ".pfx"):
        raise HTTPException(400, "শুধু .jks, .keystore, .p12 অথবা .pfx ফাইল দিন")
    data = file.file.read(20 * 1024 * 1024 + 1)
    if not data or len(data) > 20 * 1024 * 1024:
        raise HTTPException(413, "Keystore ফাইল খালি অথবা 20 MB-এর বেশি")
    # Basic container signature check: JKS magic or ASN.1 DER sequence for PKCS12.
    if not (data.startswith(bytes.fromhex("feedfeed")) or data.startswith(b"0")):
        raise HTTPException(400, "ফাইলটি JKS/PKCS12 Keystore বলে মনে হচ্ছে না")
    for old_file in KEYSTORE_DIR.glob("uploaded-signing-key.*"):
        try: old_file.unlink()
        except OSError: pass
    target = KEYSTORE_DIR / ("uploaded-signing-key" + suffix)
    target.write_bytes(data)
    try: target.chmod(0o600)
    except OSError: pass
    return {"ok": True, "filename": Path(file.filename).name, "message": "Keystore সার্ভারে Private Folder-এ আপলোড হয়েছে। Password সংরক্ষণ করা হয়নি; Sign করার সময় দিতে হবে।"}

@app.post("/api/create-app")
def create_new_app(payload: NewAppInput, user: str = Depends(require_login)):
    app_name = payload.app_name.strip()
    package = payload.package_name.strip()
    version_name = payload.version_name.strip() or "1.0"
    if not app_name or len(app_name) > 100:
        raise HTTPException(400, "App Name 1-100 অক্ষরের হতে হবে")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+", package):
        raise HTTPException(400, "Package Name সঠিক নয়; যেমন com.example.hello")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", version_name):
        raise HTTPException(400, "Version Name-এ শুধু অক্ষর, সংখ্যা, dot, underscore ও hyphen ব্যবহার করুন")
    job = uuid.uuid4().hex[:12]
    folder = ROOT / job
    decoded = folder / "decoded"
    package_path = decoded / "smali" / Path(*package.split("."))
    (decoded / "res" / "values").mkdir(parents=True, exist_ok=True)
    package_path.mkdir(parents=True, exist_ok=True)
    manifest = f'''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}" android:versionCode="1" android:versionName="{version_name}">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28" />
    <application android:label="{app_name}" android:allowBackup="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>'''
    (decoded / "AndroidManifest.xml").write_text(manifest, encoding="utf-8")
    smali = f''' .class public L{package.replace('.', '/')}/MainActivity;
.super Landroid/app/Activity;

.method public constructor <init>()V
    .locals 0
    invoke-direct {{p0}}, Landroid/app/Activity;-><init>()V
    return-void
.end method

.method protected onCreate(Landroid/os/Bundle;)V
    .locals 2
    invoke-super {{p0, p1}}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V
    new-instance v0, Landroid/widget/TextView;
    invoke-direct {{v0, p0}}, Landroid/widget/TextView;-><init>(Landroid/content/Context;)V
    const-string v1, "Hello World!"
    invoke-virtual {{v0, v1}}, Landroid/widget/TextView;->setText(Ljava/lang/CharSequence;)V
    invoke-virtual {{p0, v0}}, Landroid/app/Activity;->setContentView(Landroid/view/View;)V
    return-void
.end method
''' .lstrip()
    (package_path / "MainActivity.smali").write_text(smali, encoding="utf-8")
    (decoded / "apktool.yml").write_text(f'''version: 2.9.3
apkFileName: {package.split('.')[-1]}.apk
isFrameworkApk: false
usesFramework:
  ids:
  - 1
sdkInfo:
  minSdkVersion: '21'
  targetSdkVersion: '28'
packageInfo:
  forcedPackageId: '127'
versionInfo:
  versionCode: '1'
  versionName: '{version_name}'
''', encoding="utf-8")
    return {"ok": True, "job": job, "filename": f"{package.split('.')[-1]}.apk", "bundle_type": "New Android app project", "entries": 3,
            "apk_parts": ["New project"], "manifest": manifest,
            "files": ["AndroidManifest.xml", "apktool.yml", f"smali/{'/'.join(package.split('.'))}/MainActivity.smali"],
            "notice": "Hello World অ্যাপের project তৈরি হয়েছে। Rebuild & Sign APK চাপুন। সার্ভারে apktool, aapt, apksigner এবং Keystore কনফিগার থাকতে হবে।"}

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
            "files": files, "notice": "Account Manager যুক্ত হয়েছে। Split bundle-এর সম্পূর্ণ rebuild এখনো যুক্ত হয়নি; শুধু নির্বাচিত base APK decode হয়েছে।"}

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


ANDROID_NS = "http://schemas.android.com/apk/res/android"
ET.register_namespace("android", ANDROID_NS)
def android_attr(name):
    return "{" + ANDROID_NS + "}" + name

def manifest_root(job):
    decoded = ROOT / job / "decoded"
    manifest = decoded / "AndroidManifest.xml"
    if not manifest.is_file():
        raise HTTPException(404, "AndroidManifest.xml পাওয়া যায়নি")
    try:
        return decoded, manifest, ET.parse(manifest).getroot()
    except ET.ParseError as e:
        raise HTTPException(400, f"Manifest পড়া যায়নি: {e}")

def resolve_label(decoded, label):
    if not label:
        return ""
    if label.startswith("@string/"):
        key = label.split("/", 1)[1]
        for f in (decoded / "res").glob("values*/strings.xml"):
            try:
                root = ET.parse(f).getroot()
                for item in root.findall("string"):
                    if item.get("name") == key:
                        return "".join(item.itertext())
            except Exception:
                pass
    return label

@app.get("/api/{job}/metadata")
def get_metadata(job: str, user: str = Depends(require_login)):
    decoded, manifest, root = manifest_root(job)
    app_node = root.find("application")
    raw_label = app_node.get(android_attr("label"), "") if app_node is not None else ""
    return {"package_name": root.get("package", ""),
            "version_name": root.get(android_attr("versionName"), ""),
            "version_code": root.get(android_attr("versionCode"), ""),
            "app_label": resolve_label(decoded, raw_label),
            "raw_label": raw_label,
            "icon": app_node.get(android_attr("icon"), "") if app_node is not None else ""}

class MetadataInput(BaseModel):
    app_label: str
    package_name: str
    version_name: str = ""
    version_code: str = ""

@app.put("/api/{job}/metadata")
def update_metadata(job: str, payload: MetadataInput, user: str = Depends(require_login)):
    decoded, manifest, root = manifest_root(job)
    label = payload.app_label.strip()
    package = payload.package_name.strip()
    version_name = payload.version_name.strip()
    version_code = payload.version_code.strip()
    if not label or len(label) > 150:
        raise HTTPException(400, "App Name ১-১৫০ অক্ষরের হতে হবে")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+", package):
        raise HTTPException(400, "Package Name সঠিক নয়; যেমন com.example.app")
    if version_code and (not version_code.isdigit() or int(version_code) < 1):
        raise HTTPException(400, "Version Code ধনাত্মক পূর্ণসংখ্যা হতে হবে")
    if len(version_name) > 50:
        raise HTTPException(400, "Version Name সর্বোচ্চ ৫০ অক্ষর")
    root.set("package", package)
    if version_name:
        root.set(android_attr("versionName"), version_name)
    if version_code:
        root.set(android_attr("versionCode"), version_code)
    app_node = root.find("application")
    if app_node is None:
        raise HTTPException(400, "Manifest-এ application পাওয়া যায়নি")
    # Set a literal label so it does not depend on a translated resource key.
    app_node.set(android_attr("label"), label)
    ET.indent(root, space="    ")
    manifest.write_text(ET.tostring(root, encoding="unicode", xml_declaration=True), encoding="utf-8")
    return {"ok": True, "message": "Metadata সংরক্ষণ হয়েছে", "package_name": package,
            "app_label": label, "warning": "Package Name পরিবর্তনে কিছু অ্যাপের Smali বা deep-link reference-ও পরিবর্তন লাগতে পারে।"}

TEXT_EXTENSIONS = {".xml", ".txt", ".json", ".html", ".htm", ".css", ".js", ".smali", ".properties", ".yml", ".yaml", ".gradle", ".cfg", ".ini", ".md", ".csv", ".xml.orig"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg", ".9.png"}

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
    if target.suffix.lower() not in TEXT_EXTENSIONS:
        raise HTTPException(415, "এটি Text ফাইল নয়। Preview/Download অথবা Replace ব্যবহার করুন।")
    try:
        raw = target.read_bytes()
        if b"\x00" in raw:
            raise UnicodeDecodeError("utf-8", raw, 0, 1, "NUL byte indicates binary data")
        content = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise HTTPException(415, "ফাইলটি বৈধ UTF-8 Text নয়; Text Editor-এ Save করা যাবে না।")
    return {"path": path, "content": content, "size": target.stat().st_size}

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
    suffix = target.suffix.lower()
    rel = target.relative_to((ROOT / job / "decoded").resolve()).as_posix()
    is_image = suffix in IMAGE_EXTENSIONS or target.name.lower().endswith(".9.png")
    is_asset = rel.startswith(("assets/", "res/drawable", "res/mipmap", "res/raw/"))
    if not (is_image or is_asset):
        raise HTTPException(415, "শুধু Image অথবা অনুমোদিত Asset ফাইল Replace করা যাবে।")
    if file.filename and Path(file.filename).suffix.lower() != suffix:
        raise HTTPException(415, "Replace ফাইলের extension আগের ফাইলের সঙ্গে মিলতে হবে।")
    # Keep a recoverable copy before replacing any binary/image asset.
    backup_dir = ROOT / job / "replace-backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_name = f"{time.time_ns()}-{target.name}.bak"
    shutil.copy2(target, backup_dir / backup_name)
    target.write_bytes(data)
    return {"ok": True, "path": path, "size": len(data), "backup": backup_name,
            "message": "Asset Replace হয়েছে; আগের ফাইল Backup-এ রাখা হয়েছে।"}

@app.post("/api/{job}/text")
async def save_text(job: str, payload: dict, user: str = Depends(require_login)):
    decoded = ROOT / job / "decoded"
    path = str(payload.get("path", ""))
    target = (decoded / path).resolve()
    if decoded not in target.parents or not target.is_file():
        raise HTTPException(404, "File not found")
    if target.stat().st_size > 2_000_000:
        raise HTTPException(413, "File too large")
    if target.suffix.lower() not in TEXT_EXTENSIONS:
        raise HTTPException(415, "এটি Text ফাইল নয়; Replace ব্যবহার করুন।")
    try:
        raw = target.read_bytes()
        if b"\x00" in raw:
            raise UnicodeDecodeError("utf-8", raw, 0, 1, "NUL byte indicates binary data")
        raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise HTTPException(415, "ফাইলটি বৈধ UTF-8 Text নয়; Text Save বন্ধ।")
    target.write_text(str(payload.get("content", "")), encoding="utf-8")
    return {"ok": True}

@app.post("/api/{job}/build")
def build(job: str, alias_input: str = Form(""), store_password_input: str = Form(""),
         key_password_input: str = Form(""), user: str = Depends(require_login)):
    folder, decoded = ROOT / job, ROOT / job / "decoded"
    if not decoded.is_dir():
        raise HTTPException(404, "Unknown project — আগে New App তৈরি অথবা APK Import করুন।")
    if (folder / "upload.apks").exists() or (folder / "upload.xapk").exists():
        raise HTTPException(501, "Split APK/XAPK-এর সম্পূর্ণ rebuild এখনো সমর্থিত নয়। Single APK ব্যবহার করুন।")

    # Validate prerequisites BEFORE spending time rebuilding the APK.
    missing = [name for name in ("java", "apktool", "apksigner") if not shutil.which(name)]
    if missing:
        raise HTTPException(503, "সার্ভারে প্রয়োজনীয় Build tool নেই: " + ", ".join(missing) +
                            ". Render environment-এ এগুলো ইনস্টল করতে হবে।")

    uploaded = sorted(KEYSTORE_DIR.glob("uploaded-signing-key.*"))
    env_keystore = Path(os.getenv("APK_KEYSTORE", "/opt/keys/release.jks"))
    keystore = uploaded[0] if uploaded else env_keystore
    alias = alias_input.strip() or os.getenv("APK_KEY_ALIAS", "")
    store_password = store_password_input or os.getenv("APK_STORE_PASSWORD") or os.getenv("APK_KEY_PASSWORD", "")
    key_password = key_password_input or os.getenv("APK_KEY_PASSWORD", "") or store_password
    if not keystore.is_file():
        raise HTTPException(400, "Keystore পাওয়া যায়নি। Existing Keystore Upload করুন অথবা নতুন Keystore Generate করুন।")
    if not alias or not store_password:
        raise HTTPException(400, "Keystore Alias এবং Store Password দিন। Key Password আলাদা হলে সেটিও দিন।")

    unsigned = folder / "rebuilt-unsigned.apk"
    signed = folder / "rebuilt-signed.apk"
    for old_output in (unsigned, signed):
        try:
            old_output.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        run([shutil.which("apktool"), "b", str(decoded), "-o", str(unsigned)])
        if not unsigned.is_file() or unsigned.stat().st_size == 0:
            raise HTTPException(400, "apktool কোনো APK তৈরি করেনি। Build log পরীক্ষা করুন।")
        child_env = os.environ.copy()
        child_env["APK_KS_STORE_PASS"] = store_password
        child_env["APK_KS_KEY_PASS"] = key_password
        cmd = [shutil.which("apksigner"), "sign", "--ks", str(keystore),
               "--ks-key-alias", alias, "--ks-pass", "env:APK_KS_STORE_PASS",
               "--key-pass", "env:APK_KS_KEY_PASS", "--out", str(signed), str(unsigned)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=child_env)
        child_env.pop("APK_KS_STORE_PASS", None)
        child_env.pop("APK_KS_KEY_PASS", None)
        if proc.returncode:
            message = (proc.stderr or proc.stdout or "APK signing failed")[-3000:]
            raise HTTPException(400, "APK Sign ব্যর্থ। Alias/Password/Keystore যাচাই করুন। বিস্তারিত: " + message)
        if not signed.is_file() or signed.stat().st_size == 0:
            raise HTTPException(400, "Signing শেষ হলেও signed APK পাওয়া যায়নি।")
    except subprocess.TimeoutExpired:
        raise HTTPException(408, "Build/Sign করতে ৫ মিনিটের বেশি সময় লেগেছে; কাজ বন্ধ করা হয়েছে।")

    package_name, version_name = apk_metadata(signed)
    stored_name = f"{job}-rebuilt.apk"
    stored_path = LIBRARY / stored_name
    shutil.copy2(signed, stored_path)
    with db() as con:
        con.execute("""INSERT INTO rebuilt_apps(filename,package_name,version_name,file_path,created_at)
                       VALUES(?,?,?,?,?)""",
                    (stored_name, package_name, version_name, str(stored_path), int(time.time())))
    return {"ok": True, "download": f"/api/{job}/download", "saved_to_library": True,
            "library_filename": stored_name, "package_name": package_name,
            "version_name": version_name}

@app.get("/api/{job}/download")
def download(job: str, user: str = Depends(require_login)):
    p = ROOT / job / "rebuilt-signed.apk"
    if not p.exists():
        raise HTTPException(404, "আগে Build করুন")
    return FileResponse(p, filename="modified.apk", media_type="application/vnd.android.package-archive")


# Read-only project inspector: discovers URL literals and likely config/database assets.
@app.get("/api/{job}/inspect")
def inspect_project(job: str, user: str = Depends(require_login)):
    decoded = ROOT / job / "decoded"
    if not decoded.is_dir():
        raise HTTPException(404, "Imported project পাওয়া যায়নি")
    allowed = {".xml", ".json", ".html", ".htm", ".js", ".ts", ".css", ".txt", ".properties", ".yaml", ".yml", ".smali", ".gradle", ".gradle", ".conf", ".ini"}
    url_re = re.compile(r"https?://[^\s\"'<>\\)]+", re.I)
    urls, configs, databases = set(), [], []
    scanned = 0
    for p in decoded.rglob("*"):
        if not p.is_file():
            continue
        rel = str(p.relative_to(decoded)).replace("\\", "/")
        low = rel.lower()
        if p.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
            databases.append({"path": rel, "size": p.stat().st_size})
        if any(k in low for k in ("config", "setting", "environment", "firebase", "google-services")) or p.suffix.lower() in {".json", ".properties", ".yaml", ".yml", ".ini", ".conf"}:
            configs.append({"path": rel, "size": p.stat().st_size})
        if p.suffix.lower() not in allowed or p.stat().st_size > 1_000_000:
            continue
        try:
            content = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        for match in url_re.findall(content):
            if len(urls) < 300:
                urls.add(match.rstrip(".,;"))
    return {"scanned_text_files": scanned, "api_urls": sorted(urls),
            "config_files": sorted(configs, key=lambda x: x["path"])[:300],
            "database_files": sorted(databases, key=lambda x: x["path"])[:100],
            "notice": "এটি শুধু APK-এর ভেতরের ফাইল পরীক্ষা করে। বাইরের সার্ভার/ডেটাবেজে পরিবর্তন করে না।"}


# Replace an explicitly supplied server base URL in supported decoded UTF-8 text files.
@app.post("/api/{job}/replace-server")
def replace_server_url(job: str, payload: dict, user: str = Depends(require_login)):
    decoded = ROOT / job / "decoded"
    if not decoded.is_dir():
        raise HTTPException(404, "Imported project পাওয়া যায়নি")
    old_url = str(payload.get("old_url", "")).strip().rstrip("/")
    new_url = str(payload.get("new_url", "")).strip().rstrip("/")
    def valid_base(value):
        parsed = urlparse(value)
        return (parsed.scheme in {"http", "https"} and bool(parsed.netloc)
                and not parsed.username and not parsed.password
                and not any(ch.isspace() for ch in value))
    if not valid_base(old_url) or not valid_base(new_url):
        raise HTTPException(400, "পুরোনো ও নতুন সার্ভারের পূর্ণ http:// বা https:// URL দিন")
    if old_url == new_url:
        raise HTTPException(400, "দুটি URL একই")
    allowed = {".xml", ".json", ".html", ".htm", ".js", ".ts", ".css", ".txt", ".properties", ".yaml", ".yml", ".smali", ".gradle", ".conf", ".ini"}
    backup_root = ROOT / job / "server-replace-backups"
    changed, total = [], 0
    for f in decoded.rglob("*"):
        if not f.is_file() or f.suffix.lower() not in allowed or f.stat().st_size > 2_000_000:
            continue
        try:
            original = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        # Accept the exact base URL with or without a trailing slash.
        updated = original.replace(old_url, new_url)
        if old_url + "/" in original:
            updated = updated.replace(old_url + "/", new_url + "/")
        if updated != original:
            rel = f.relative_to(decoded)
            backup = backup_root / rel
            backup.parent.mkdir(parents=True, exist_ok=True)
            if not backup.exists():
                backup.write_text(original, encoding="utf-8")
            f.write_text(updated, encoding="utf-8")
            count = original.count(old_url)
            total += count
            changed.append({"path": str(rel).replace("\\", "/"), "replacements": count})
    return {"changed_files": changed, "files_changed": len(changed), "replacements": total,
            "backup_created": bool(changed),
            "notice": "শুধু সমর্থিত UTF-8 Text ফাইলে হুবহু URL বদলানো হয়েছে। Native/encrypted/obfuscated code, server API compatibility বা remote database বদলায়নি।"}
