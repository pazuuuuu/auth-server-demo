import { defineConfig } from "vite";

// 127.0.0.1:9100 で待つ（認可サーバに登録した redirect_uri・ログアウト後の戻り先・CORS の origin と同じ。docs/test-rp.md §5）
export default defineConfig({
  server: { host: "127.0.0.1", port: 9100, strictPort: true },
  preview: { host: "127.0.0.1", port: 9100, strictPort: true },
  test: { environment: "jsdom" },
});
