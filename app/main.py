"""
Campaign operations console (teaching lab) — HARDENED (solution) variant.

main（脆弱構成）に対する多層修正の解答。4層を独立に修正する:
  層1 受け付け検証 : 拡張子の許可リスト＋マジックバイト＋Content-Type を検証し危険な種類を拒否
  層2 保存先の分離 : 保存先外への指定を遮断し、応答は nosniff + attachment、保存先は noexec
  層3 認可         : 運用担当トークンの認証と担当キャンペーンの当事者確認
  層4 検知・通知    : 検知を運用担当へ通知（ALERT_CHANNEL）し alert_notifications へ記録

実装の詳細は公式発表の推定・特定ではなく、教材用に創作したもの。
"""
import hashlib
import json
import os
import pathlib
import secrets

import psycopg
from fastapi import FastAPI, File, Request, UploadFile
from fastapi.responses import JSONResponse, Response

SERVICE = "jusnity-campaign-console-lab"
VARIANT = "hardened-solution"

DB_URL = os.environ.get("DATABASE_URL", "")
DATA_DIR = pathlib.Path(os.environ.get("LAB_DATA_DIR", "/srv"))
ASSET_DIR = DATA_DIR / "public_assets"
EXPORT_DIR = DATA_DIR / "exports"
# 通知設定の見直し：検知を運用担当へ知らせる宛先。
ALERT_CHANNEL = os.environ.get("ALERT_CHANNEL", "").strip()

SAFE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp"}

app = FastAPI(title="campaign-console-lab", docs_url=None, redoc_url=None, openapi_url=None)

UNAUTH = JSONResponse({"detail": "authentication_required"}, status_code=401)
FORBIDDEN = JSONResponse({"detail": "forbidden_or_not_participant"}, status_code=403)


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


def confined_asset_path(name: str):
    """保存先の中に収まる実パスを返す。外へ出る指定や不正な名前は None。"""
    if not name or name.startswith("/") or ".." in name:
        return None
    base = ASSET_DIR.resolve()
    try:
        target = (ASSET_DIR / name).resolve()
    except Exception:
        return None
    if target != base and base not in target.parents:
        return None
    return target


def token_from(request: Request) -> str:
    h = request.headers.get("authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return ""


def operator_for_token(conn, token: str):
    if not token:
        return None
    th = hashlib.sha256(token.encode()).hexdigest()
    return conn.execute(
        "SELECT operator_code, campaign_code FROM operators WHERE token_sha256 = %s", (th,)
    ).fetchone()


def record_detection(conn, kind: str, severity: str, detail_ref: str) -> int:
    """検知は常に記録し、通知設定が有効なら運用担当へ通知する（個人情報・トークンは入れない）。"""
    event_id = conn.execute(
        "INSERT INTO security_events(event_kind, severity, detected, detail_ref) "
        "VALUES (%s, %s, TRUE, %s) RETURNING event_id",
        (kind, severity, detail_ref),
    ).fetchone()[0]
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
    with db() as conn:
        # 層3：認証（運用担当トークン）。
        op = operator_for_token(conn, token_from(request))
        if op is None:
            return UNAUTH

        data = await file.read()
        name = file.filename or ""
        ext = os.path.splitext(name)[1].lower()
        # 層1：受け付け検証（検知は検証と独立に動く）。
        if is_dangerous(name, file.content_type or "", data):
            record_detection(conn, "suspicious_upload", "high", f"ext={ext or 'none'}")
            return JSONResponse({"detail": "unsupported_file_type"}, status_code=415)

        # 層2：保存名はサーバーが生成（クライアントの名前・パスは使わない）。
        stored = secrets.token_hex(8) + ext
        ASSET_DIR.mkdir(parents=True, exist_ok=True)
        with open(ASSET_DIR / stored, "wb") as fh:
            fh.write(data)
    return JSONResponse(
        {"stored_as": stored, "url": f"/api/assets?name={stored}", "bytes": len(data)}
    )


@app.get("/api/assets")
def get_asset(request: Request, name: str):
    with db() as conn:
        # 層3：認証。
        op = operator_for_token(conn, token_from(request))
        if op is None:
            return UNAUTH

        # 層2：保存先の外を指す指定は検知して拒否する。
        target = confined_asset_path(name)
        if target is None:
            record_detection(conn, "path_traversal_attempt", "critical", f"name_len={len(name)}")
            return FORBIDDEN
        if not target.is_file():
            return JSONResponse({"detail": "not_found"}, status_code=404)
        body = target.read_bytes()

    # 層2：中身を推測実行させない応答ヘッダ。
    headers = {
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": f'attachment; filename="{target.name}"',
        "Cache-Control": "no-store",
    }
    return Response(body, media_type="application/octet-stream", headers=headers)


@app.get("/api/exports/{campaign}")
def get_export(request: Request, campaign: str):
    with db() as conn:
        # 層3：認証と当事者（担当キャンペーン）確認。
        op = operator_for_token(conn, token_from(request))
        if op is None:
            return UNAUTH
        _, op_campaign = op
        if op_campaign.lower() != campaign.lower():
            return FORBIDDEN

    f = EXPORT_DIR / f"entries_{campaign.lower()}.json"
    if not f.is_file():
        return JSONResponse({"detail": "not_found"}, status_code=404)
    return Response(
        f.read_bytes(),
        media_type="application/json",
        headers={"Cache-Control": "no-store"},
    )
