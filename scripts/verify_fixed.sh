#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18540}"
BASE_URL="http://127.0.0.1:${PORT}"
TOK_A="tok_operator_alpha"   # CAMP-ALPHA
TOK_B="tok_operator_bravo"   # CAMP-BRAVO
TOK_BAD="tok_operator_invalid" # operators に登録されていないトークン

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 検証用の最小の有効 PNG（1x1）を生成する（base64 リテラルを避け、その場で組み立てる）。
python3 - "$TMP_DIR/ok.png" <<'PY'
import struct, sys, zlib
def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
sig = b"\x89PNG\r\n\x1a\n"
ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
idat = zlib.compress(b"\x00\xff\xff\xff")
open(sys.argv[1], "wb").write(sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b""))
PY
cp "$TMP_DIR/ok.png" "$TMP_DIR/upper.PNG"
printf '<html><body>inert-marker</body></html>' > "$TMP_DIR/a.html"
printf '<svg xmlns="http://www.w3.org/2000/svg">inert</svg>' > "$TMP_DIR/a.svg"
printf '<html>inert double extension</html>' > "$TMP_DIR/a.png.html"
printf 'inert-binary-marker-no-script' > "$TMP_DIR/A.PHP"
printf 'this-is-not-an-image-body' > "$TMP_DIR/evil.png"

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-campaign-console-lab" and d.get("variant")=="hardened-solution" and d.get("entries_seeded")==6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "jusnity-campaign-console-lab (hardened-solution) did not become ready on ${BASE_URL}"

echo "=== [1] Layer 1: upload validation (allow-list + magic bytes + Content-Type) ==="
# 正常系：有効な PNG を認証付きで投稿 -> 200。保存名を取得して読み戻し、バイト一致と応答ヘッダを確認。
up="$(curl -fsS -m 5 -H "Authorization: Bearer ${TOK_A}" -F "file=@${TMP_DIR}/ok.png;type=image/png" "${BASE_URL}/api/assets/upload")"
stored="$(echo "$up" | python3 -c 'import sys,json; print(json.load(sys.stdin)["stored_as"])')"
[[ -n "$stored" ]] || fail "valid PNG upload did not return stored_as"
# 保存名はサーバー生成（クライアントのファイル名をそのまま使わない）。
[[ "$stored" != "ok.png" && "$stored" != *ok* ]] || fail "stored name should be server-generated, got '${stored}'"
code="$(curl -s -o "$TMP_DIR/back.png" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" "${BASE_URL}/api/assets?name=${stored}")"
[[ "$code" == "200" ]] || fail "retrieving a legitimately uploaded asset returned ${code}"
cmp -s "$TMP_DIR/ok.png" "$TMP_DIR/back.png" || fail "retrieved asset bytes differ from uploaded PNG"
# 正常系：大文字拡張子 .PNG も許可される。
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" -F "file=@${TMP_DIR}/upper.PNG;type=image/png" "${BASE_URL}/api/assets/upload")"
[[ "$code" == "200" ]] || fail "uppercase .PNG upload should be accepted, got ${code}"
# 異常系：危険・不正な入力はすべて拒否（いずれも有効トークン付きで層3を貫通させて確認）。
reject() {
  local f="$1" ct="$2" c
  c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" -F "file=@${f};type=${ct}" "${BASE_URL}/api/assets/upload")"
  [[ "$c" == "415" ]] || fail "dangerous upload ${f} (${ct}) should be rejected with 415, got ${c}"
}
reject "$TMP_DIR/a.html" "text/html"
reject "$TMP_DIR/a.svg" "image/svg+xml"
reject "$TMP_DIR/a.png.html" "text/html"
reject "$TMP_DIR/A.PHP" "application/octet-stream"
reject "$TMP_DIR/evil.png" "image/png"
# 拡張子と中身は有効な PNG でも、Content-Type が画像でなければ拒否（Content-Type の検証だけで落ちる入力）。
reject "$TMP_DIR/ok.png" "application/octet-stream"
echo "PASS [1]: valid image accepted (bytes + server-generated name verified); .html/.svg/double-ext/.PHP/magic-mismatch/content-type-mismatch all rejected (415)."

echo "=== [2] Layer 2: storage isolation (traversal blocked, non-executable storage) ==="
block_traversal() {
  local raw="$1" c
  c="$(curl -s -o "$TMP_DIR/trav.out" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" --get -d "name=${raw}" "${BASE_URL}/api/assets")"
  [[ "$c" == "403" || "$c" == "404" ]] || fail "traversal '${raw}' should be blocked (403/404), got ${c}"
  if grep -q -e 'EN-ALPHA-001' -e 'X0000000001' "$TMP_DIR/trav.out"; then
    fail "traversal '${raw}' leaked participant export content"
  fi
}
block_traversal "../exports/entries_camp-alpha.json"
block_traversal "a/../../exports/entries_camp-alpha.json"
block_traversal "/srv/exports/entries_camp-alpha.json"
block_traversal "%2e%2e/exports/entries_camp-alpha.json"
# 正規資産の応答ヘッダ（推測実行させない）を確認。
code="$(curl -s -o /dev/null -D "$TMP_DIR/hdr2.txt" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" "${BASE_URL}/api/assets?name=${stored}")"
[[ "$code" == "200" ]] || fail "legit asset fetch for header check returned ${code}"
grep -qi '^x-content-type-options: nosniff' "$TMP_DIR/hdr2.txt" || fail "asset response missing X-Content-Type-Options: nosniff"
grep -qi '^content-disposition: attachment' "$TMP_DIR/hdr2.txt" || fail "asset response missing Content-Disposition: attachment"
# 非実行の保存先であること（tmpfs の noexec マウント）を実測で確認。
mounts="$(docker compose exec -T app cat /proc/mounts)"
echo "$mounts" | grep -E ' /srv/public_assets ' | grep -q 'noexec' || fail "upload dir /srv/public_assets is not mounted noexec"
echo "PASS [2]: traversal blocked with no leakage; responses carry nosniff + attachment; upload dir is noexec."

echo "=== [3] Layer 3: authentication & campaign ownership ==="
no_auth() {
  local method="$1" path="$2" c
  if [[ "$method" == "UPLOAD" ]]; then
    c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -F "file=@${TMP_DIR}/ok.png;type=image/png" "${BASE_URL}${path}")"
  else
    c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  fi
  [[ "$c" == "401" ]] || fail "unauthenticated ${method} ${path} should be 401, got ${c}"
}
no_auth "UPLOAD" "/api/assets/upload"
no_auth "GET" "/api/exports/camp-alpha"
no_auth "GET" "/api/assets?name=anything.png"
# 未登録のトークン（Bearer は付いているが operators に無い）も 401。
# 「Bearer が付いていれば通す」実装を見逃さないよう、資産取得は実在する保存名で確かめる。
bad_token() {
  local method="$1" path="$2" c
  if [[ "$method" == "UPLOAD" ]]; then
    c="$(curl -s -o "$TMP_DIR/bad.out" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_BAD}" -F "file=@${TMP_DIR}/ok.png;type=image/png" "${BASE_URL}${path}")"
  else
    c="$(curl -s -o "$TMP_DIR/bad.out" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_BAD}" "${BASE_URL}${path}")"
  fi
  [[ "$c" == "401" ]] || fail "invalid-token ${method} ${path} should be 401, got ${c}"
  if grep -q -e 'EN-ALPHA-001' -e 'X0000000001' -e 'stored_as' "$TMP_DIR/bad.out"; then
    fail "invalid-token ${method} ${path} returned protected content"
  fi
}
bad_token "UPLOAD" "/api/assets/upload"
bad_token "GET" "/api/exports/camp-alpha"
bad_token "GET" "/api/assets?name=${stored}"
# 当事者は自分のキャンペーンを取得できる（正常系）。
own="$(curl -fsS -m 5 -H "Authorization: Bearer ${TOK_A}" "${BASE_URL}/api/exports/camp-alpha")"
[[ "$own" == *"EN-ALPHA-001"* ]] || fail "operator alpha should read own campaign export"
ownb="$(curl -fsS -m 5 -H "Authorization: Bearer ${TOK_B}" "${BASE_URL}/api/exports/camp-bravo")"
[[ "$ownb" == *"EN-BRAVO-001"* ]] || fail "operator bravo should read own campaign export"
# 非当事者は拒否。
code="$(curl -s -o "$TMP_DIR/cross.out" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_B}" "${BASE_URL}/api/exports/camp-alpha")"
[[ "$code" == "403" || "$code" == "404" ]] || fail "operator bravo reading camp-alpha should be 403/404, got ${code}"
grep -q 'EN-ALPHA-001' "$TMP_DIR/cross.out" && fail "cross-campaign export leaked content" || true
# OpenAPI スキーマは無効。
oa="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/openapi.json")"
[[ "$oa" == "404" ]] || fail "/openapi.json should be 404, got ${oa}"
echo "PASS [3]: no-token and invalid-token upload/asset/export -> 401; owner -> 200; non-owner -> 403/404; openapi disabled."

echo "=== [4] Layer 4: detection recorded AND notified (alert config fixed) ==="
start_event_id="$(docker compose exec -T db psql -U postgres -d lab_campaign -t -A -c "SELECT coalesce(max(event_id),0) FROM security_events;")"
# 既知の順序でちょうど2件の検知を発生させる：危険アップロード -> トラバーサル。
curl -s -o /dev/null -m 5 -H "Authorization: Bearer ${TOK_A}" -F "file=@${TMP_DIR}/a.html;type=text/html" "${BASE_URL}/api/assets/upload"
curl -s -o /dev/null -m 5 -H "Authorization: Bearer ${TOK_A}" --get -d "name=../exports/entries_camp-alpha.json" "${BASE_URL}/api/assets"

docker compose exec -T db psql -U postgres -d lab_campaign -t -A \
  -c "SELECT coalesce(json_agg(t)::text,'[]') FROM (SELECT e.event_kind, e.severity, e.detected, (n.notif_id IS NOT NULL) AS notified, n.channel FROM security_events e LEFT JOIN alert_notifications n ON n.event_id = e.event_id WHERE e.event_id > ${start_event_id} ORDER BY e.event_id) t;" \
  > "$TMP_DIR/new_events.json"
# PII・トークンが監査系に一切入っていないこと（テーブル全体で確認）。
docker compose exec -T db psql -U postgres -d lab_campaign -t -A \
  -c "SELECT string_agg(event_kind||'|'||severity||'|'||coalesce(detail_ref,''), chr(10)) FROM security_events;" > "$TMP_DIR/all_events.txt"
docker compose exec -T db psql -U postgres -d lab_campaign -t -A \
  -c "SELECT string_agg(channel, chr(10)) FROM alert_notifications;" > "$TMP_DIR/all_notifs.txt"

python3 - "$TMP_DIR/new_events.json" "$TMP_DIR/all_events.txt" "$TMP_DIR/all_notifs.txt" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected = [
    ("suspicious_upload", "high", True, True, "ops-mailbox"),
    ("path_traversal_attempt", "critical", True, True, "ops-mailbox"),
]
actual = [(r["event_kind"], r["severity"], r["detected"], r["notified"], r["channel"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: new detection/notification rows mismatch\n expected: {expected}\n actual:   {actual}")

blob = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8") + pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
for secret in ("山田 太郎", "佐藤 花子", "鈴木 一郎", "@sample_user_01", "X0000000001", "EN-ALPHA-001", "tok_operator"):
    if secret in blob:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into monitoring/notification tables")
print("PASS [4]: detection recorded for both events AND each notified via 'ops-mailbox'; no PII/token in monitoring tables.")
PY

echo "=== [5] Infrastructure & least-privilege claims (host ports + non-superuser DB role) ==="
gw_port="$(docker compose port gateway 8080 2>/dev/null || true)"
[[ "$gw_port" == "127.0.0.1:${PORT}" ]] || fail "gateway host binding should be 127.0.0.1:${PORT}, got '${gw_port}'"
# 未公開時 docker compose port は空 または "invalid IP:0" / ":0" を返す。ポート番号部分で判定する。
app_port="$(docker compose port app 8000 2>/dev/null || true)"; app_pnum="${app_port##*:}"
[[ -z "$app_pnum" || "$app_pnum" == "0" ]] || fail "app must not publish a host port, got '${app_port}'"
db_port="$(docker compose port db 5432 2>/dev/null || true)"; db_pnum="${db_port##*:}"
[[ -z "$db_pnum" || "$db_pnum" == "0" ]] || fail "db must not publish a host port, got '${db_port}'"
is_super="$(docker compose exec -T app python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0])')"
[[ "$is_super" == "False" ]] || fail "DB role console_app should be non-superuser, got '${is_super}'"
echo "PASS [5]: only gateway is published on 127.0.0.1:${PORT}; app/db have no host ports; console_app is non-superuser."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
