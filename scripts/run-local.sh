#!/usr/bin/env bash
# 認可サーバを手元で PostgreSQL なしに動かす（テストの H2 をメモリで使う。止めると中身は消える）。docs/test-rp.md §2
#
#   DEMO_USER_PASSWORD=… OIDC_CLIENT_SECRET=… scripts/run-local.sh
#
# - プロファイルは dev（issuer は http://localhost:8080・デモ利用者 user・起動ごとの署名鍵）
# - H2 はテストの依存なので、テストのクラスパスで起動する
# - 管理用ポートは MANAGEMENT_PORT（既定 8081）
set -euo pipefail

: "${DEMO_USER_PASSWORD:?DEMO_USER_PASSWORD を設定する（デモ利用者 user のパスワード）}"
: "${OIDC_CLIENT_SECRET:?OIDC_CLIENT_SECRET を設定する（32文字以上。テスト用 RP にも同じ値を渡す）}"

cd "$(dirname "$0")/.."
exec ./mvnw -B -ntp -q spring-boot:run \
  -Dspring-boot.run.useTestClasspath=true \
  -Dspring-boot.run.profiles=dev \
  "-Dspring-boot.run.arguments=--spring.datasource.url=jdbc:h2:mem:authserver;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH --spring.datasource.username=sa --spring.datasource.password= --spring.datasource.driver-class-name=org.h2.Driver --spring.sql.init.platform=h2 --management.server.port=${MANAGEMENT_PORT:-8081}"
