# harness-data

ハーネス（ガイドとセンサー）の**指摘の記録と週次レポート**だけを置く孤立ブランチ。main と履歴を共有しない。
設計は main の `docs/harness.md` §8（元は `pazuuuuu/webmailer` のハーネス設計 §10）。

- `events/YYYY-MM.jsonl` — 1件1行の事象（追記のみ・書き換えない）
- `reports/YYYY-Www.md` — 週次レポート（機械で出した数字。改善の提案はしない）
- `state.json` — 取り込み済みの CI の実行と PR（2度入れないため）

★書き手は `.github/workflows/harness-collect.yml` だけ（週1回・手動でも動かせる）。コードの PR からここへは書かない。
★public リポジトリ：事象にはファイル・ルールID・1行の要約まで。秘密情報・個人情報を入れない。
