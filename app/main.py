"""
Campaign operations console (teaching lab) — VULNERABLE variant.

教材用の軽量キャンペーン運用コンソール。公式発表の構造（ファイルアップロード機能の
不備を侵入経路に、サーバー上の参加者情報が閲覧・ダウンロードされた形跡／監視システムは
検知したが通知設定の不備で把握が遅れた）を、架空データだけで再現するための最小実装。

この main ブランチは脆弱構成のみを含む（解答なし）。実装の詳細は公式発表の推定・特定では
なく、教材用に創作したもの。
"""
import hashlib
import json
import os
import pathlib

import psycopg
from fastapi import FastAPI, File, Request, UploadFile
from fastapi.responses import JSONResponse, Response

SERVICE = "jusnity-campaign-console-lab"
VARIANT = "vulnerable-main"

DB_URL = os.environ.get("DATABASE_URL", "")
DATA_DIR = pathlib.Path(os.environ.get("LAB_DATA_DIR", "/srv"))
ASSET_DIR = DATA_DIR / "public_assets"
EXPORT_DIR = DATA_DIR / "exports"
# 通知設定（監視の検知を運用担当へ知らせる宛先）。空のときは通知を送らない。
ALERT_CHANNEL = os.environ.get("ALERT_CHANNEL", "").strip()

SAFE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp"}

app = FastAPI(title="campaign-console-lab", docs_url=None, redoc_url=None)


def db():
    return psycopg.connect(DB_URL, autocommit=True)


def magic_ok(ext: str, data: bytes) -> bool:
    if ext == ".png":
        return data[:8] == b"\x89PNG\r\n\x1a\n"
    if ext in (".jpg", ".jpeg"):
        return data[:3] == b"\xff\xd8\xff"
    if ext == ".gif":
        return data[:6] in (b"GIF87a", b"GIF89a")
    if ext == ".webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


def is_dangerous(filename: str, content_type: str, data: bytes) -> bool:
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in SAFE_EXT:
        return True
    if not (content_type or "").lower().startswith("image/"):
        return True
    if not magic_ok(ext, data):
        return True
    return False


def looks_like_traversal(name: str) -> bool:
    if not name:
        return False
    if name.startswith("/") or ".." in name:
        return True
    base = ASSET_DIR.resolve()
    try:
        target = (ASSET_DIR / name).resolve()
    except Exception:
        return True
    return target != base and base not in target.parents


def token_from(request: Request) -> str:
    h = request.headers.get("authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return ""


def operator_for_token(conn, token: str):
    if not token:
        return None
    th = hashlib.sha256(token.encode()).hexdigest()
    row = conn.execute(
        "SELECT operator_code, campaign_code FROM operators WHERE token_sha256 = %s", (th,)
    ).fetchone()
    return row  # (operator_code, campaign_code) or None


def record_detection(conn, kind: str, severity: str, detail_ref: str) -> int:
    """監視システム相当の検知。検知自体は常に記録する（個人情報・トークンは入れない）。"""
    row = conn.execute(
        "INSERT INTO security_events(event_kind, severity, detected, detail_ref) "
        "VALUES (%s, %s, TRUE, %s) RETURNING event_id",
        (kind, severity, detail_ref),
    ).fetchone()
    event_id = row[0]
    # 通知設定の不備：ALERT_CHANNEL が空だと、検知しても運用担当へ通知されない。
    if ALERT_CHANNEL:
        conn.execute(
            "INSERT INTO alert_notifications(event_id, channel) VALUES (%s, %s)",
            (event_id, ALERT_CHANNEL),
        )
    return event_id


def count_entries() -> int:
    total = 0
    if EXPORT_DIR.is_dir():
        for f in EXPORT_DIR.glob("entries_*.json"):
            try:
                total += len(json.loads(f.read_text(encoding="utf-8")).get("entries", []))
            except Exception:
                pass
    return total


@app.get("/ready")
def ready():
    operators = None
    try:
        with db() as conn:
            operators = conn.execute("SELECT count(*) FROM operators").fetchone()[0]
    except Exception:
        operators = None
    return {
        "service": SERVICE,
        "variant": VARIANT,
        "entries_seeded": count_entries(),
        "operators": operators,
        "alert_channel_configured": bool(ALERT_CHANNEL),
    }


@app.get("/")
def index():
    return Response(
        "<!doctype html><meta charset=utf-8><title>campaign console lab</title>"
        "<h1>campaign operations console (teaching lab)</h1>"
        "<p>asset upload / participant entry export console.</p>",
        media_type="text/html; charset=utf-8",
    )


@app.post("/api/assets/upload")
async def upload_asset(request: Request, file: UploadFile = File(...)):
    data = await file.read()
    name = file.filename or "upload.bin"
    content_type = file.content_type or ""
    dangerous = is_dangerous(name, content_type, data)

    with db() as conn:
        if dangerous:
            # 監視は不審なアップロードを検知する（通知は ALERT_CHANNEL 次第）。
            record_detection(conn, "suspicious_upload", "high", f"ext={os.path.splitext(name)[1].lower()}")

    # 脆弱点（層1）：受け付けるファイル形式・内容・Content-Type を検証せず、
    # 認証も確かめずにそのまま保存する。
    stored = os.path.basename(name)
    ASSET_DIR.mkdir(parents=True, exist_ok=True)
    with open(ASSET_DIR / stored, "wb") as fh:
        fh.write(data)
    return JSONResponse(
        {"stored_as": stored, "url": f"/api/assets?name={stored}", "bytes": len(data)}
    )


@app.get("/api/assets")
def get_asset(request: Request, name: str):
    with db() as conn:
        if looks_like_traversal(name):
            # 監視は経路外アクセスの試みを検知する。
            record_detection(conn, "path_traversal_attempt", "critical", f"name_len={len(name)}")

    # 脆弱点（層2）：保存先の外へ出る指定を遮断せず、認証も確かめずにそのまま読み出す。
    path = os.path.join(str(ASSET_DIR), name)
    if not os.path.isfile(path):
        return JSONResponse({"detail": "not_found"}, status_code=404)
    with open(path, "rb") as fh:
        body = fh.read()
    return Response(body, media_type="application/octet-stream")


@app.get("/api/exports/{campaign}")
def get_export(request: Request, campaign: str):
    # 脆弱点（層3）：参加者情報の書き出しを、認証も当事者確認もなしに返す。
    f = EXPORT_DIR / f"entries_{campaign.lower()}.json"
    if not f.is_file():
        return JSONResponse({"detail": "not_found"}, status_code=404)
    return Response(f.read_bytes(), media_type="application/json")
