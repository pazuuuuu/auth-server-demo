-- PostgreSQL だけで流す（spring.sql.init.platform=postgresql。テストの H2 は読まない）。schema.sql の後に流れる。何度流しても同じ結果になる
-- Supabase は public の表を Data API（PostgREST）で外に出す。ここの表は行ごとの決まり（ポリシー）を作らずに RLS を有効にし、
-- anon・authenticated の役割からは1行も見えないようにする。表の持ち主（このアプリがつなぐ役割）は RLS を通らずに読み書きできる（docs/deploy.md §4）
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth2_registered_client ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth2_authorization ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth2_authorization_consent ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth2_rotated_refresh_token ENABLE ROW LEVEL SECURITY;
ALTER TABLE password_reset_token ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_credentials ENABLE ROW LEVEL SECURITY;
