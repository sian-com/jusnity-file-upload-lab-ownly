"""
Campaign operations console (teaching lab) — HARDENED (solution) variant.

main（脆弱構成）に対する多層修正の解答。4層を独立に修正する:
  層1 受け付け検証 : 拡張子の許可リスト＋先頭の署名（マジックバイト）＋申告 Content-Type の簡易検査。
                     画像としての完全性や無害性までは保証しない（署名の後ろに任意のデータが続いても受理する）
  層2 保存先の分離 : 保存先外への指定を遮断し、応答は nosniff + attachment、保存先は noexec の tmpfs
  層3 認可         : 運用担当トークンの認証と担当キャンペーンの当事者確認（資産もキャンペーンごとに分ける）
  層4 検知・通知    : 検知1件ごとに通知キュー alert_notifications へ1件記録（ALERT_CHANNEL 宛）。
                     人への配送（メール送信など）は扱わない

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
# 資源の上限：1ファイルの大きさ（保存先 tmpfs の総容量は docker-compose.yml の size= で別に制限する）。
MAX_UPLOAD_BYTES = 5 * 1024 * 1024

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


def ext_label(filename: str) -> str:
    """監査ログ用の拡張子ラベル。入力由来の文字列をそのまま残さず、既知の値だけに正規化する。"""
    ext = os.path.splitext(filename or "")[1].lower()
    if not ext:
        return "none"
    return ext if ext in SAFE_EXT else "other"


def is_dangerous(filename: str, content_type: str, data: bytes) -> bool:
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in SAFE_EXT:
        return True
    if not (content_type or "").lower().startswith("image/"):
        return True
    if not magic_ok(ext, data):
        return True
    return False


def campaign_asset_dir(campaign_code: str) -> pathlib.Path:
    """資産はキャンペーンごとの保存先に置く（担当外のキャンペーンの資産は取得できない）。"""
    return ASSET_DIR / campaign_code.lower()


def confined_asset_path(base_dir: pathlib.Path, name: str):
    """保存先の中に収まる実パスを返す。外へ出る指定や不正な名前は None。"""
    if not name or name.startswith("/") or ".." in name:
        return None
    base = base_dir.resolve()
    try:
        target = (base_dir / name).resolve()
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
    """検知を記録し、通知設定が有効なら通知キューへ1件記録する（個人情報・トークンは入れない）。"""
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

        # 上限より1バイト多く読み、超えたら拒否する（全体をメモリへ読み込まない）。
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        name = file.filename or ""
        # 層1：受け付け検証（検知は検証と独立に動く。監査ログには正規化した拡張子だけを残す）。
        if is_dangerous(name, file.content_type or "", data):
            record_detection(conn, "suspicious_upload", "high", f"ext={ext_label(name)}")
            return JSONResponse({"detail": "unsupported_file_type"}, status_code=415)
        if len(data) > MAX_UPLOAD_BYTES:
            return JSONResponse({"detail": "file_too_large"}, status_code=413)

        # 層2：保存名はサーバーが生成（クライアントの名前・パスは使わない）。
        stored = secrets.token_hex(8) + ext_label(name)
        dest_dir = campaign_asset_dir(op[1])
        dest_dir.mkdir(parents=True, exist_ok=True)
        try:
            with open(dest_dir / stored, "wb") as fh:
                fh.write(data)
        except OSError:
            # 保存先の総容量（tmpfs の size=）を超えたときは、書きかけを消して拒否する。
            (dest_dir / stored).unlink(missing_ok=True)
            return JSONResponse({"detail": "storage_full"}, status_code=507)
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

        # 層2：保存先（担当キャンペーンの資産）の外を指す指定は検知して拒否する。
        target = confined_asset_path(campaign_asset_dir(op[1]), name)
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
