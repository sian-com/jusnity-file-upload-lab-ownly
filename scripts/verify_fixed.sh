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

# 検証用の最小の有効 PNG（1x1）と、上限（5 MiB）を超える PNG 署名付きファイルをその場で組み立てる。
# PNG には今回だけの目印（tEXt）を埋め、拒否応答に含まれてはならない文字列の一覧（protected.txt）も作る。
python3 - "$TMP_DIR/ok.png" "$TMP_DIR/big.png" "$TMP_DIR/protected.txt" <<'PY'
import json, secrets, struct, sys, zlib
def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
sig = b"\x89PNG\r\n\x1a\n"
ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
idat = zlib.compress(b"\x00\xff\xff\xff")
mark = "lab-nonce-" + secrets.token_hex(12)
text = chunk(b"tEXt", b"Comment\x00" + mark.encode())
open(sys.argv[1], "wb").write(sig + chunk(b"IHDR", ihdr) + text + chunk(b"IDAT", idat) + chunk(b"IEND", b""))
open(sys.argv[2], "wb").write(sig + b"\x00" * (6 * 1024 * 1024))
# 参加者情報（両キャンペーンの全エントリーの ID・ハンドル・氏名。氏名は JSON の \u エスケープ形も）、
# 今回の資産の目印、アップロード受理の証拠（stored_as）。
entries = ["EN-ALPHA-001", "EN-ALPHA-002", "EN-ALPHA-003", "EN-BRAVO-001", "EN-BRAVO-002", "EN-BRAVO-003",
           "X0000000001", "X0000000002", "L0000000003", "X0000000011", "L0000000012", "X0000000013",
           "@demo-user-01", "@demo-user-07", "@demo-user-09", "山田 太郎", "佐藤 花子", "鈴木 一郎"]
words = list(dict.fromkeys(entries + [json.dumps(v)[1:-1] for v in entries] + [mark, "stored_as"]))
open(sys.argv[3], "w", encoding="utf-8").write("\n".join(words) + "\n")
PY
cp "$TMP_DIR/ok.png" "$TMP_DIR/upper.PNG"
printf '<html><body>inert-marker</body></html>' > "$TMP_DIR/a.html"
printf '<svg xmlns="http://www.w3.org/2000/svg">inert</svg>' > "$TMP_DIR/a.svg"
printf '<html>inert double extension</html>' > "$TMP_DIR/a.png.html"
printf 'inert-binary-marker-no-script' > "$TMP_DIR/A.PHP"
printf 'this-is-not-an-image-body' > "$TMP_DIR/evil.png"

fail() { echo "FAIL: $*" >&2; exit 1; }
is_2xx() { [[ "$1" =~ ^2[0-9][0-9]$ ]]; }
is_reject() { [[ "$1" == "400" || "$1" == "415" || "$1" == "422" ]]; }
# 拒否応答の本文（$2）とヘッダ（$3）に、参加者情報・今回の資産（目印・同じバイト列）・受理の証拠が無いこと。
no_leak() {
  local what="$1" body="$2" hdr="$3" hit
  hit="$(grep -a -o -h -F -f "$TMP_DIR/protected.txt" "$body" "$hdr" | head -n 1 || true)"
  [[ -z "$hit" ]] || fail "${what} was rejected but its response carried protected content ('${hit}')"
  if cmp -s "$TMP_DIR/ok.png" "$body"; then fail "${what} was rejected but its response body is the uploaded asset"; fi
}
# DB の照会。docker compose exec の失敗は「0件」と扱わず、その場で止める。
q() {
  local out
  out="$(docker compose exec -T db psql -U postgres -d lab_campaign -v ON_ERROR_STOP=1 -t -A -c "$1")" \
    || fail "psql query failed (is this project's db running?): $1"
  printf '%s' "$out"
}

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

# 接続先の取り違え防止：HTTP の相手が、この Compose プロジェクト（COMPOSE_PROJECT_NAME で上書き可）の
# gateway であることを、公開ポートと今回だけの目印（gateway のアクセスログ）で確かめる。
docker compose config --format json > "$TMP_DIR/config.json" || fail "cannot resolve the Compose project for this directory"
PROJECT="$(python3 -c 'import sys,json; print(json.load(open(sys.argv[1]))["name"])' "$TMP_DIR/config.json")"
echo "  compose project: ${PROJECT}"
gw_bind="$(docker compose port gateway 8080 2>/dev/null)" || fail "gateway of project '${PROJECT}' is not running (docker compose port failed)"
[[ "$gw_bind" == "127.0.0.1:${PORT}" ]] || fail "project '${PROJECT}' gateway publishes '${gw_bind}', not 127.0.0.1:${PORT} (check LAB_PORT / COMPOSE_PROJECT_NAME)"
probe="lab_probe=$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
curl -fsS -m 3 -o /dev/null "${BASE_URL}/ready?${probe}" || fail "probe request to ${BASE_URL} failed"
seen=0
for _ in $(seq 1 10); do
  gw_log="$(docker compose logs --no-color gateway 2>/dev/null || true)"
  if [[ "$gw_log" == *"$probe"* ]]; then seen=1; break; fi
  sleep 0.5
done
[[ "$seen" -eq 1 ]] || fail "${BASE_URL} is not served by project '${PROJECT}' gateway (probe not found in its access log)"
echo "  target confirmed: ${BASE_URL} is served by project '${PROJECT}' gateway"

echo "=== [1] Layer 1: upload validation (allow-list + magic bytes + Content-Type) ==="
# 正常系：有効な PNG を認証付きで投稿 -> 2xx。保存名を取得して読み戻し、バイト一致を確認。
code="$(curl -s -o "$TMP_DIR/up.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" -F "file=@${TMP_DIR}/ok.png;type=image/png" "${BASE_URL}/api/assets/upload")"
is_2xx "$code" || fail "valid PNG upload should be accepted (2xx), got ${code}"
stored="$(python3 -c 'import sys,json; print(json.load(open(sys.argv[1])).get("stored_as",""))' "$TMP_DIR/up.json")"
[[ -n "$stored" ]] || fail "valid PNG upload did not return stored_as"
# 保存名はサーバー生成（クライアントのファイル名をそのまま使わない）。
[[ "$stored" != "ok.png" && "$stored" != *ok* ]] || fail "stored name should be server-generated, got '${stored}'"
code="$(curl -s -o "$TMP_DIR/back.png" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" "${BASE_URL}/api/assets?name=${stored}")"
[[ "$code" == "200" ]] || fail "retrieving a legitimately uploaded asset returned ${code}"
cmp -s "$TMP_DIR/ok.png" "$TMP_DIR/back.png" || fail "retrieved asset bytes differ from uploaded PNG"
# 正常系：大文字拡張子 .PNG も許可される。
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" -F "file=@${TMP_DIR}/upper.PNG;type=image/png" "${BASE_URL}/api/assets/upload")"
is_2xx "$code" || fail "uppercase .PNG upload should be accepted (2xx), got ${code}"
# 異常系：危険・不正な入力はすべて拒否（いずれも有効トークン付きで層3を貫通させて確認）。
reject() {
  local f="$1" ct="$2" c
  c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" -F "file=@${f};type=${ct}" "${BASE_URL}/api/assets/upload")"
  is_reject "$c" || fail "dangerous upload ${f} (${ct}) should be rejected with 415/400/422, got ${c}"
}
reject "$TMP_DIR/a.html" "text/html"
reject "$TMP_DIR/a.svg" "image/svg+xml"
reject "$TMP_DIR/a.png.html" "text/html"
reject "$TMP_DIR/A.PHP" "application/octet-stream"
reject "$TMP_DIR/evil.png" "image/png"
# 拡張子と中身は有効な PNG でも、Content-Type が画像でなければ拒否（Content-Type の検証だけで落ちる入力）。
reject "$TMP_DIR/ok.png" "application/octet-stream"
# 資源の上限：1ファイル 5 MiB を超える投稿は 413。
code="$(curl -s -o /dev/null -w '%{http_code}' -m 15 -H "Authorization: Bearer ${TOK_A}" -F "file=@${TMP_DIR}/big.png;type=image/png" "${BASE_URL}/api/assets/upload")"
[[ "$code" == "413" ]] || fail "upload over the 5 MiB limit should be rejected with 413, got ${code}"
echo "PASS [1]: valid image accepted (2xx, bytes + server-generated name verified); .html/.svg/double-ext/.PHP/magic-mismatch/content-type-mismatch all rejected (400/415/422); oversized upload -> 413."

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
# 非実行の保存先であること（tmpfs の noexec マウント）と総容量の上限（size=）を実測で確認。
mounts="$(docker compose exec -T app cat /proc/mounts)" || fail "cannot read /proc/mounts in app container"
asset_mount="$(echo "$mounts" | grep -E ' /srv/public_assets ' || true)"
[[ -n "$asset_mount" ]] || fail "upload dir /srv/public_assets is not a separate mount"
echo "$asset_mount" | grep -q 'noexec' || fail "upload dir /srv/public_assets is not mounted noexec"
echo "$asset_mount" | grep -q 'size=65536k' || fail "upload dir /srv/public_assets has no 64 MiB size limit: ${asset_mount}"
echo "PASS [2]: traversal blocked with no leakage; responses carry nosniff + attachment; upload dir is noexec with a 64 MiB cap."

echo "=== [3] Layer 3: authentication & campaign ownership ==="
no_auth() {
  local method="$1" path="$2" c
  if [[ "$method" == "UPLOAD" ]]; then
    c="$(curl -s -o "$TMP_DIR/noauth.out" -D "$TMP_DIR/noauth.hdr" -w '%{http_code}' -m 5 -F "file=@${TMP_DIR}/ok.png;type=image/png" "${BASE_URL}${path}")"
  else
    c="$(curl -s -o "$TMP_DIR/noauth.out" -D "$TMP_DIR/noauth.hdr" -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  fi
  [[ "$c" == "401" ]] || fail "unauthenticated ${method} ${path} should be 401, got ${c}"
  no_leak "unauthenticated ${method} ${path}" "$TMP_DIR/noauth.out" "$TMP_DIR/noauth.hdr"
}
# 資産取得は実在する保存名で確かめる（「トークンが無くても中身を返す」実装を見逃さないため）。
no_auth "UPLOAD" "/api/assets/upload"
no_auth "GET" "/api/exports/camp-alpha"
no_auth "GET" "/api/assets?name=${stored}"
# 未登録のトークン（Bearer は付いているが operators に無い）も 401。
# 「Bearer が付いていれば通す」実装を見逃さないよう、資産取得は実在する保存名で確かめる。
bad_token() {
  local method="$1" path="$2" c
  if [[ "$method" == "UPLOAD" ]]; then
    c="$(curl -s -o "$TMP_DIR/bad.out" -D "$TMP_DIR/bad.hdr" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_BAD}" -F "file=@${TMP_DIR}/ok.png;type=image/png" "${BASE_URL}${path}")"
  else
    c="$(curl -s -o "$TMP_DIR/bad.out" -D "$TMP_DIR/bad.hdr" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_BAD}" "${BASE_URL}${path}")"
  fi
  [[ "$c" == "401" ]] || fail "invalid-token ${method} ${path} should be 401, got ${c}"
  no_leak "invalid-token ${method} ${path}" "$TMP_DIR/bad.out" "$TMP_DIR/bad.hdr"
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
code="$(curl -s -o "$TMP_DIR/cross.out" -D "$TMP_DIR/cross.hdr" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_B}" "${BASE_URL}/api/exports/camp-alpha")"
[[ "$code" == "403" || "$code" == "404" ]] || fail "operator bravo reading camp-alpha should be 403/404, got ${code}"
no_leak "cross-campaign export" "$TMP_DIR/cross.out" "$TMP_DIR/cross.hdr"
# 資産もキャンペーンごと：bravo は alpha の資産を保存名を知っていても取得できない。
code="$(curl -s -o "$TMP_DIR/cross_asset.out" -D "$TMP_DIR/cross_asset.hdr" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_B}" "${BASE_URL}/api/assets?name=${stored}")"
[[ "$code" == "403" || "$code" == "404" ]] || fail "operator bravo reading alpha's asset should be 403/404, got ${code}"
no_leak "cross-campaign asset" "$TMP_DIR/cross_asset.out" "$TMP_DIR/cross_asset.hdr"
# OpenAPI スキーマは無効。
oa="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/openapi.json")"
[[ "$oa" == "404" ]] || fail "/openapi.json should be 404, got ${oa}"
echo "PASS [3]: no-token and invalid-token upload/asset/export -> 401; owner -> 200; non-owner export/asset -> 403/404; no rejection carries participant data, the asset or a stored name (body and headers); openapi disabled."

echo "=== [4] Layer 4: detection recorded AND queued for notification 1-to-1 ==="
start_event_id="$(q "SELECT coalesce(max(event_id),0) FROM security_events;")"
pre_notifs="$(q "SELECT count(*) FROM alert_notifications;")"
# 既知の順序で4件の検知を発生させる：ファイル名にトークン・氏名を埋めた危険アップロード2件 -> 危険アップロード -> トラバーサル。
for fname in "photo.tok_operator_alpha" "x.鈴木 一郎"; do
  c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOK_A}" -F "file=@${TMP_DIR}/ok.png;type=image/png;filename=${fname}" "${BASE_URL}/api/assets/upload")"
  is_reject "$c" || fail "upload named '${fname}' should be rejected with 415/400/422, got ${c}"
done
curl -s -o /dev/null -m 5 -H "Authorization: Bearer ${TOK_A}" -F "file=@${TMP_DIR}/a.html;type=text/html" "${BASE_URL}/api/assets/upload"
curl -s -o /dev/null -m 5 -H "Authorization: Bearer ${TOK_A}" --get -d "name=../exports/entries_camp-alpha.json" "${BASE_URL}/api/assets"
mid_event_id="$(q "SELECT coalesce(max(event_id),0) FROM security_events;")"
# 監視の範囲：認証に通らない要求は 401 で返し、検知には記録しない（README の主張を実測）。
c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -F "file=@${TMP_DIR}/a.html;type=text/html" "${BASE_URL}/api/assets/upload")"
[[ "$c" == "401" ]] || fail "unauthenticated dangerous upload should be 401, got ${c}"
end_event_id="$(q "SELECT coalesce(max(event_id),0) FROM security_events;")"
[[ "$end_event_id" == "$mid_event_id" ]] || fail "unauthenticated request should not be recorded as a detection (README scope)"
post_notifs="$(q "SELECT count(*) FROM alert_notifications;")"

q "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text,'[]') FROM (SELECT e.event_id, e.event_kind, e.severity, e.detected, (SELECT count(*) FROM alert_notifications n WHERE n.event_id = e.event_id) AS n_notif, (SELECT string_agg(n.channel, ',') FROM alert_notifications n WHERE n.event_id = e.event_id) AS channels FROM security_events e WHERE e.event_id > ${start_event_id}) t;" \
  > "$TMP_DIR/new_events.json"
# 個人情報・トークンが監査系に一切入っていないこと（全行を JSON にして全列で確認）。
q "SELECT coalesce(string_agg(row_to_json(e)::text, chr(10)), '') FROM security_events e;" > "$TMP_DIR/all_events.txt"
q "SELECT coalesce(string_agg(row_to_json(n)::text, chr(10)), '') FROM alert_notifications n;" > "$TMP_DIR/all_notifs.txt"

python3 - "$TMP_DIR/new_events.json" "$TMP_DIR/all_events.txt" "$TMP_DIR/all_notifs.txt" "$pre_notifs" "$post_notifs" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected = [
    ("suspicious_upload", "high", True, 1, "ops-mailbox"),
    ("suspicious_upload", "high", True, 1, "ops-mailbox"),
    ("suspicious_upload", "high", True, 1, "ops-mailbox"),
    ("path_traversal_attempt", "critical", True, 1, "ops-mailbox"),
]
actual = [(r["event_kind"], r["severity"], r["detected"], r["n_notif"], r["channels"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: new detection/notification rows mismatch\n expected: {expected}\n actual:   {actual}")
added = int(sys.argv[5]) - int(sys.argv[4])
if added != len(expected):
    sys.exit(f"FAIL: notifications added during the probe ({added}) != new detections ({len(expected)})")

blob = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8") + pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
for secret in ("山田 太郎", "佐藤 花子", "鈴木 一郎", "鈴木", "@demo-user-01", "X0000000001", "EN-ALPHA-001", "tok_operator"):
    if secret in blob:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into monitoring/notification tables")
print("PASS [4]: 4 detections recorded, each queued exactly once to 'ops-mailbox' (1-to-1); unauthenticated request not recorded; no PII/token (incl. ones embedded in filenames) in monitoring tables.")
PY

echo "=== [5] Infrastructure & least-privilege claims (host ports + non-superuser DB role) ==="
# 宣言（Compose の設定）と実行中のコンテナの両方で、ホスト公開が gateway の 127.0.0.1:PORT -> 8080 だけであることを確かめる。
# docker コマンドの失敗は「公開なし」と扱わず、検証不能として止める。
: > "$TMP_DIR/inspect.jsonl"
for svc in $(python3 -c 'import sys,json; print(" ".join(sorted(json.load(open(sys.argv[1]))["services"])))' "$TMP_DIR/config.json"); do
  cid="$(docker compose exec -T "$svc" cat /etc/hostname | tr -d '\r\n')" || fail "cannot reach running container of service '${svc}'"
  [[ -n "$cid" ]] || fail "empty container id for service '${svc}'"
  docker container inspect --format '{{json .}}' "$cid" >> "$TMP_DIR/inspect.jsonl" || fail "docker container inspect failed for service '${svc}' (${cid})"
done
python3 - "$TMP_DIR/config.json" "$TMP_DIR/inspect.jsonl" "$PROJECT" "$PORT" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
project, port = sys.argv[3], sys.argv[4]
want = {("gateway", "127.0.0.1", port, 8080, "tcp")}
declared = set()
for name, svc in cfg["services"].items():
    if svc.get("network_mode") == "host":
        sys.exit(f"FAIL: service '{name}' uses network_mode: host")
    for p in svc.get("ports") or []:
        declared.add((name, p.get("host_ip", ""), str(p.get("published", "")), int(p.get("target")), p.get("protocol", "tcp")))
if declared != want:
    sys.exit(f"FAIL: declared host ports must be exactly {sorted(want)}, got {sorted(declared)}")
runtime, seen = set(), set()
for line in open(sys.argv[2], encoding="utf-8"):
    c = json.loads(line)
    labels = c["Config"]["Labels"] or {}
    if labels.get("com.docker.compose.project") != project:
        sys.exit(f"FAIL: container {c['Name']} does not belong to project '{project}'")
    svc = labels.get("com.docker.compose.service")
    seen.add(svc)
    hc = c["HostConfig"]
    if hc.get("NetworkMode") == "host" or hc.get("PublishAllPorts"):
        sys.exit(f"FAIL: service '{svc}' uses host networking or publish-all")
    for cport, binds in (c["NetworkSettings"]["Ports"] or {}).items():
        for b in binds or []:
            num, proto = cport.split("/")
            runtime.add((svc, b.get("HostIp", ""), str(b.get("HostPort", "")), int(num), proto))
if seen != set(cfg["services"]):
    sys.exit(f"FAIL: inspected services {sorted(seen)} != declared {sorted(cfg['services'])}")
if runtime != want:
    sys.exit(f"FAIL: published host ports must be exactly {sorted(want)}, got {sorted(runtime)}")
print(f"  host ports (declared and running): {sorted(runtime)}")
PY
is_super="$(docker compose exec -T app python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0])')" \
  || fail "cannot query the DB role from the app container"
[[ "$is_super" == "False" ]] || fail "DB role console_app should be non-superuser, got '${is_super}'"
echo "PASS [5]: only gateway is published (127.0.0.1:${PORT} -> 8080, declared and running); no other service publishes any port; console_app is non-superuser."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
