-- 教材用キャンペーン運用コンソールの初期化（架空データ）。
-- main / solution で共通。実在のサービス・会社とは無関係。

-- アプリ接続用ロール（スーパーユーザーではない）。
CREATE ROLE console_app LOGIN PASSWORD 'console_app_demo_pass';

-- 運用担当（キャンペーン単位）。トークンは SHA-256 で保管する。
CREATE TABLE operators (
    operator_code TEXT PRIMARY KEY,
    campaign_code TEXT NOT NULL,
    token_sha256  TEXT NOT NULL
);

-- 監視システムが記録する検知イベント（個人情報・トークンは入れない）。
CREATE TABLE security_events (
    event_id   SERIAL PRIMARY KEY,
    event_kind TEXT NOT NULL,
    severity   TEXT NOT NULL,
    detected   BOOLEAN NOT NULL DEFAULT TRUE,
    detail_ref TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 教材の通知キュー：検知を運用担当へ知らせるための記録（通知設定が有効なときだけ入る）。
-- 本ラボはこの表への記録までを扱い、メール送信など人への配送は行わない。
-- 1件の検知に通知は1件まで（event_id の一意制約）。
CREATE TABLE alert_notifications (
    notif_id  SERIAL PRIMARY KEY,
    event_id  INTEGER NOT NULL UNIQUE REFERENCES security_events(event_id),
    channel   TEXT NOT NULL,
    queued_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 架空の運用担当2名。トークンは tok_operator_alpha / tok_operator_bravo の SHA-256。
INSERT INTO operators (operator_code, campaign_code, token_sha256) VALUES
    ('OP-ALPHA', 'CAMP-ALPHA', 'fbf812568a535258b87a05f36953249f89683b2a7ec8b278b5176d7ae94b2052'),
    ('OP-BRAVO', 'CAMP-BRAVO', '61b13fac60745b4f4aea41e03fae727caa51ee64fcb8f085cc44b05b116b21fc');

GRANT SELECT ON operators TO console_app;
GRANT SELECT, INSERT ON security_events TO console_app;
GRANT SELECT, INSERT ON alert_notifications TO console_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO console_app;
