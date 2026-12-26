import { defineConfig } from "@playwright/test";

// 実ブラウザでの通し（docs/test-rp.md §6）。認可サーバ・テスト用 RP（test-rp/）・SPA（test-spa/）を起動してから流す。
// 値は通しのテストのためだけのもの（本物の秘密ではない。本番には使わない）
export const DEMO_USER_PASSWORD = "e2e-only-demo-password-0123";
const OIDC_CLIENT_SECRET = "e2e-only-client-secret-0123456789abcdef";

export default defineConfig({
  testDir: "./tests",
  // 認可サーバは1つで、同意の記録などを共有するので、順に流す
  workers: 1,
  fullyParallel: false,
  // 落ちたら落ちたままにする（やり直しで不安定さを隠さない）
  retries: 0,
  timeout: 60_000,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    screenshot: "only-on-failure",
    trace: "off",
  },
  // 上から順に起動する（テスト用 RP は起動のときに認可サーバのディスカバリを読むので、認可サーバが先）
  webServer: [
    {
      // 出力は logs/ に（CI で落ちたときの成果物 test-reports に入る。通しのためだけの捨ての環境の DEBUG ログ）
      command: "mkdir -p logs && exec ../scripts/run-local.sh > logs/authserver.log 2>&1",
      url: "http://localhost:8080/.well-known/openid-configuration",
      env: { DEMO_USER_PASSWORD, OIDC_CLIENT_SECRET, MANAGEMENT_PORT: "18081" },
      timeout: 180_000,
      reuseExistingServer: false,
      stdout: "ignore",
      stderr: "ignore",
    },
    {
      command: "mkdir -p logs && exec ../mvnw -B -ntp -q -f ../test-rp/pom.xml spring-boot:run > logs/test-rp.log 2>&1",
      url: "http://127.0.0.1:9000/",
      env: { OIDC_CLIENT_SECRET },
      timeout: 180_000,
      reuseExistingServer: false,
      stdout: "ignore",
      stderr: "ignore",
    },
    {
      command: "npm --prefix ../test-spa run dev",
      url: "http://127.0.0.1:9100/",
      timeout: 60_000,
      reuseExistingServer: false,
      stdout: "ignore",
      stderr: "pipe",
    },
  ],
});
