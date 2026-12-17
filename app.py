import os, shutil, subprocess, uuid, zipfile, secrets
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException, Depends
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBasic, HTTPBasicCredentials

ROOT = Path(os.getenv("WORK_DIR", "./work")).resolve()
ROOT.mkdir(parents=True, exist_ok=True)
security = HTTPBasic()
app = FastAPI(title="APK Control Center Mobile")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

def require_login(credentials: HTTPBasicCredentials = Depends(security)):
    expected_user = os.getenv("DASHBOARD_USER", "admin")
    expected_pass = os.getenv("APK_DASHBOARD_PASSWORD")
    if not expected_pass:
        raise HTTPException(503, "Set APK_DASHBOARD_PASSWORD in deployment environment")
    ok = secrets.compare_digest(credentials.username, expected_user) and secrets.compare_digest(credentials.password, expected_pass)
    if not ok:
        raise HTTPException(401, "ভুল ইউজারনেম বা পাসওয়ার্ড", headers={"WWW-Authenticate": "Basic"})
    return credentials.username

app.mount("/static", StaticFiles(directory="static"), name="static")

def run(cmd, cwd=None):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=300)
    if p.returncode:
        raise HTTPException(400, (p.stderr or p.stdout or "Command failed")[-4000:])
    return p.stdout

@app.get("/")
def home(user: str = Depends(require_login)):
    return FileResponse("static/index.html")

@app.post("/api/upload")
async def upload(file: UploadFile = File(...), user: str = Depends(require_login)):
    if not file.filename.lower().endswith(".apk"):
        raise HTTPException(400, "শুধু .apk ফাইল আপলোড করুন")
    job = uuid.uuid4().hex[:12]
    folder = ROOT/job
    folder.mkdir()
    apk = folder/"original.apk"
    with apk.open("wb") as out:
        shutil.copyfileobj(file.file, out)
    try:
        with zipfile.ZipFile(apk) as z:
            names = z.namelist()
    except zipfile.BadZipFile:
        shutil.rmtree(folder, ignore_errors=True)
        raise HTTPException(400, "Invalid APK archive")
    decoded = folder/"decoded"
    run(["apktool", "d", "-f", str(apk), "-o", str(decoded)])
    manifest = decoded/"AndroidManifest.xml"
    return {"job": job, "filename": file.filename, "entries": len(names),
            "manifest": manifest.read_text(errors="replace") if manifest.exists() else "",
            "files": [str(p.relative_to(decoded)) for p in decoded.rglob("*") if p.is_file()][:3000]}

@app.get("/api/{job}/file")
def read_file(job: str, path: str, user: str = Depends(require_login)):
    decoded = ROOT/job/"decoded"
    target = (decoded/path).resolve()
    if decoded not in target.parents or not target.is_file():
        raise HTTPException(404, "File not found")
    if target.stat().st_size > 2_000_000:
        raise HTTPException(413, "ফাইলটি টেক্সট প্রিভিউয়ের জন্য বড়")
    return {"path": path, "content": target.read_text(errors="replace")}

@app.post("/api/{job}/text")
async def save_text(job: str, payload: dict, user: str = Depends(require_login)):
    decoded = ROOT/job/"decoded"
    path = str(payload.get("path", ""))
    target = (decoded/path).resolve()
    if decoded not in target.parents or not target.is_file():
        raise HTTPException(404, "File not found")
    if target.stat().st_size > 2_000_000:
        raise HTTPException(413, "File too large")
    target.write_text(str(payload.get("content", "")), encoding="utf-8")
    return {"ok": True}

@app.post("/api/{job}/build")
def build(job: str, user: str = Depends(require_login)):
    folder = ROOT/job
    decoded = folder/"decoded"
    if not decoded.exists():
        raise HTTPException(404, "Unknown project")
    unsigned = folder/"rebuilt-unsigned.apk"
    run(["apktool", "b", str(decoded), "-o", str(unsigned)])
    keystore = Path(os.getenv("APK_KEYSTORE", "/opt/keys/release.jks"))
    if not keystore.exists():
        raise HTTPException(500, "Keystore কনফিগার করা হয়নি।")
    signed = folder/"rebuilt-signed.apk"
    alias = os.getenv("APK_KEY_ALIAS", "")
    password = os.getenv("APK_KEY_PASSWORD", "")
    if not alias or not password:
        raise HTTPException(500, "Signing alias/password কনফিগার করা হয়নি।")
    run(["apksigner", "sign", "--ks", str(keystore), "--ks-key-alias", alias,
         "--ks-pass", f"pass:{password}", "--key-pass", f"pass:{password}",
         "--out", str(signed), str(unsigned)])
    return {"download": f"/api/{job}/download"}

@app.get("/api/{job}/download")
def download(job: str, user: str = Depends(require_login)):
    p = ROOT/job/"rebuilt-signed.apk"
    if not p.exists():
        raise HTTPException(404, "আগে Build করুন")
    return FileResponse(p, filename="modified.apk", media_type="application/vnd.android.package-archive")
