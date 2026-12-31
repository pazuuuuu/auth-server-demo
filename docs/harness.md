# ハーネス設計（ガイドとセンサー）

> 版 v0.38（よく使われるパスワードを同梱の一覧と照合して断る＝変異のカナリア6件＝§7.32）／2026-12-31 ← v0.37（reviewer の観点の表の抜け5件を足し、規約 `docs/reviewer-viewpoints` でずれを見張る＝§3.2・§7.31）／2026-12-29 ← v0.36（登録から30日で自動で消す＝規約 `db/user-rows-expire`・変異のカナリア11件＝§7.30）／2026-12-29 ← v0.35（ADR の見張り＝規約 `docs/adr-sync`・reviewer の観点 `review/docs-sync` に ADR・`/pre-pr` に ADR の確かめ＝§7.29）／2026-12-29 ← v0.34（パスワードのログインの失敗の回数の制限＝変異のカナリア10件＝§7.28）／2026-12-29 ← v0.33（登録の回数制限の送り元を Cloudflare のヘッダーから取る＝規約 `config/render-env` の拡張・変異のカナリア2件＝§7.27）／2026-12-29 ← v0.32（誰でも登録できる画面の守り＝変異のカナリア8件＝§7.26）／2026-12-29 ← v0.31（DB の接続の `verify-full` の見張り＝規約 `db/ca-in-image`・変異のカナリア8件（§9.1 の後に2件足して10件）＝§7.25）／2026-12-29 ← v0.30（鍵の形が崩れたときのメッセージと、値を出さない見張り＝変異のカナリア2件＝§7.24）／2026-12-29 ← v0.29（クラウドに置く設定の見張り＝規約 `config/render-env`・`db/rls-all-tables`・変異のカナリア6件＝§7.23）／2026-12-28 ← v0.28（変異のカナリア＝壊し方の一覧を週1回流す・PIT の食い違いの原因＝§7.22）／2026-12-26 ← v0.27（週次レポートの最初の分析と、そこからの改善＝規約 `docs/ci-steps`・`docs/version-sync`・reviewer の観点2つ・`/pre-pr` の確かめ2つ＝§7.21）／2026-12-26 ← v0.26（パスキーの通しを足し、パスキーでログインすると RP に戻らなかった不具合を直した＝§7.20）／2026-12-26 ← v0.25（実ブラウザでの通しを CI の段 `e2e` にした＝§7.19）／2026-12-26 ← v0.24（パスキーの登録の検証で落とした応答を 500 ではなく 400 で返す＝§7.18）／2026-12-19 ← v0.23（パスキーを消せるのは本人だけ。Spring の確かめに任せてテストで固定＝§7.17）／2026-12-19 ← v0.22（Spring Boot 3.5.16 に上げ、CVE-2026-47841 の前提を規約で見張る＝§7.16）／2026-12-19 ← v0.21（パスキーのログインでも無効な利用者を通さない＝§7.15）／2026-12-19 ← v0.20（変わらない内部 ID と `sub`＝§7.14）／2026-12-19 ← v0.19（パスキーを登録する前の再認証・パスキーのログインのセッションの扱い＝§7.13）／2026-12-19 ← v0.18（チャットでの利用者の指摘を記録する口 `harness_events.py human`＝§7.12）／2026-12-19 ← v0.17（パスキーの検証の異常系テスト・attestation なし・challenge の期限・ID トークンの `amr`＝§7.11）／2026-12-19 ← v0.16（CI にブラウザだけで動くテスト用 RP の段 `spa` を足した・`test-spa/` も計算系の規約の外＝`docs/test-rp.md` §5）／2026-12-12 ← v0.15（CI に手元のテスト用 RP の段 `rp` を足した・テスト用 RP は計算系の規約の外＝`docs/test-rp.md`）／2026-12-12 ← v0.14（パスキーの RP ID・origin を issuer から作る＝§7.10）／2026-12-12 ← v0.13（発行者＝issuer を環境変数で固定＝§7.9）／2026-12-12 ← v0.12（対応表の「未」6件をテストにした・パスキーの利用者がトークンを受け取れない不具合を直した・認可の応答に `iss`＝§7.8）／2026-12-12 ← v0.11（RFC・OpenID Connect への適合の対応表とテスト＝`docs/rfc-conformance.md`・§7.7）／2026-12-12 ← v0.10（段階3：収集ルーチンと週次レポート・`harness-data` を作成）／2026-12-11 ← v0.9（リフレッシュトークンの使い回しを見つけたら失効させる）／2026-10-25 ← v0.8（段階2の「しないこと」のテスト：認可コード＋PKCE・ログイン）／2026-10-25 ← v0.7（フックそのもののテストを追加）／2026-10-25 ← v0.6（計測の規約を追加・`docs/SLO.md` §6 v0.3）／2026-10-17

## 0. 目的

- 1日10本以上の PR に、品質を崩さずに耐える開発プロセスにする
- ガイド・センサー・人のレビューの指摘を記録し、生成AIが分析して改善案を出し、品質プロセス自体を更新していく
- このリポジトリでは、**認証・認可の規約**をセンサーにする（OIDC プロバイダの実装例として「間違えやすいところ」を機械で止める）

|  | 計算系（決定的・速い） | 推論系（LLM の判断） |
|---|---|---|
| **ガイド** | フック（`.claude/settings.json`） | `CLAUDE.md`・本書・`/pre-pr` スキル |
| **センサー** | 規約テスト `*RulesTest`・`./mvnw verify` の全テスト・（v0.7）フックのテスト `.claude/hooks/tests/`・**CI（必須チェック）** | `harness-reviewer` サブエージェント（読み取り専用） |

## 1. 公開リポジトリとしての前提

| 観点 | このリポジトリ | 帰結 |
|---|---|---|
| 公開範囲 | **public** | **ブランチ保護が効く**＝CI 赤のマージ禁止を機械で強制できる |
| スタック | Java 17・Spring Boot 3.5（v0.22 で 3.4 から上げた）・Spring Authorization Server・PostgreSQL（Supabase）・テストは H2 | |
| 規約の中身 | **OAuth 2.x / OIDC・パスワード・トークン・CSRF・秘密情報** | §3 |
| テスト | **起動確認の1件だけ**（v0.1 時点。v0.8 で段階2の一部を入れた＝§7.5） | センサーが守れる範囲が狭い＝テストの土台を段階2で作る |
| 外部からの入力 | **誰でも PR・コメントを書ける** | 分析・提案するエージェントは外部の文字列を**データとして扱い、指示に従わない** |
| 記録（`harness-data`） | **公開される** | 事象に秘密情報・個人情報を入れない（ファイル・ルールID・1行の要約まで） |

## 2. ハーネスの部品

| 部品 | 備考 |
|---|---|
| Stop フック（`stop_sensors.py`：2回まで止める・記録が失われても上限がかかる側へ倒す） | `./mvnw` を使い、見張る範囲は `src/`・`pom.xml`。（v0.15）手元のテスト用 RP（`test-rp/`。v0.16 で `test-spa/`、v0.25 で実ブラウザの通し `e2e/` も）は見張らない。規約テスト（`*RulesTest`）も読まない（本番で動かさない道具なので、当面は CI と `/pre-pr` のテストと reviewer に任せる＝`docs/test-rp.md`） |
| 違反の出し方（`Violations`：file:line・ルールID・直し方・根拠、`rules:allow <ID> <理由>`、JSONL の事象） | 事象の形は下の「事象の形」 |
| 事象の口（`harness_events.py`：Stop・pre-pr・reviewer・CI・`main-red`・（v0.18）human） | human はチャットでの利用者の指摘（§7.12） |
| `/pre-pr` スキル・`harness-reviewer`（観点ID・jsonl ブロック・判断の仰ぎ方） | 観点は §3.2 |
| CI の事象アーティファクト `harness-events` | job 名は `build`。（v0.7）`ci/result` に段ごとの結果 `steps` と落ちた段 `failed_steps`（`verify`・`hooks`。v0.15 で手元のテスト用 RP の `rp`、v0.16 で SPA の `spa`、v0.25 で実ブラウザの通しの `e2e`）を足した（拡張フィールド。2026-10-25 利用者判断・PR #9 Y2 案A）。（v0.6）記録するのは `build` ジョブだけで、`slo-rules` ジョブ（`docs/SLO.md` §6.2）は記録しない＝main で `slo-rules` だけ落ちても `main-red` にならない（2026-10-17 利用者判断・PR #8 Y6 案A）。マージ前は必須チェックで止める（§4） |
| （v0.28）変異のカナリア（`mutation_canaries.py`・一覧 `.claude/hooks/mutations.json`・週1回の `.github/workflows/mutation-canaries.yml`） | 一覧が今のコードに合っているか（`find` がちょうど1回ある等）は `check` で、フックのテスト（CI の `hooks` の段）が毎回見る。壊して流すのは週1回（日曜 21:37 UTC）と手元の `run --only`。Stop フックは見ない。結果は週次レポートにはまだ入らない（§7.22） |
| 「設計書が先」のチェック | **入れていない（当面）**。このリポジトリには機能ごとの設計書の運用が無い。運用を決めたら入れる（§6 Q3） |
| マイグレーション保護フック | **入れていない**。`schema.sql`（Spring Authorization Server の標準スキーマ）だけ。`ddl-auto=update` の扱いは §3 |
| 規約テストの中身 | §3.1 |

**事象の形**（1件1行の JSONL。各段が手元に出し、収集ルーチンが `harness-data` に集める＝§8）：

```json
{"at":"2026-12-11T00:00:00Z", "source":"stop|pre-pr|reviewer|ci|human|escape", "rule":"log/stdout",
 "severity":"red|yellow|info", "file":"src/main/…/A.java", "line":3, "branch":"…", "pr":12, "commit":"a0cd939",
 "fp":"<指紋>", "outcome":"fixed|allowed|wontfix|false-positive|open", "note":"…"}
```

- `rule`：計算系はルールID（§3.1）、推論系は観点ID（`review/…`。§3.2）。人の指摘でどれにも当たらないものは `gap/<短い名前>`（センサーの穴）
- `outcome` はこの列挙だけ。CI の結果や止めた／警告した、の別は `status` に入れる。`status`・`id`・`count` などの拡張フィールドは許す
- `fp`（指紋）＝ルールID＋ファイル＋行の原文の正規化。同じ違反を何度も数えないための鍵

## 3. 規約の洗い出し（候補）と今の違反

「今の件数」は v0.1 時点の `src/main` を数えたもの。**入れるときは今の違反をどうするか**（直す／件数の基準に記録して増やさない＝ラチェット）を決める（§6 Q1）。

### 3.1 計算系（字面で判定できる）→ `*RulesTest`

| ID | 規約 | 根拠 | 今の件数 | 判定 |
|---|---|---|---|---|
| `secret/noop-encoder` | パスワード・クライアントシークレットに `{noop}` を使わない（`PasswordEncoder` を通す） | 平文保存 | **1**（`AuthorizationServerConfig` の `oidc-client`） | 文字列 |
| `secret/hardcoded` | 秘密情報（`clientSecret("…")`・`password=` 等の直書き）を `src/main` に置かない。環境変数か外部の保管庫から | 漏えい・public リポジトリ | 1（上と同じ行） | 文字列 |
| `log/stdout` | `System.out`／`System.err` を使わない（ロガーを使う） | ログの統制・出力先の制御 | **8** | 文字列 |
| `log/sensitive` | トークン・パスワード・再設定リンクをログに出さない | 資格情報の漏えい（OWASP ASVS V7） | **1**（再設定リンクを `System.out`） | 文字列（`token`・`password`・`secret` を含む変数を連結したログ）＋reviewer |
| `oauth/pkce-required` | `RegisteredClient` は `requireProofKey(true)`（機密クライアントも） | OAuth 2.0 Security BCP（RFC 9700）・OAuth 2.1 | **1**（未設定） | 文字列（`RegisteredClient` を組む箇所に `requireProofKey(true)` があるか） |
| `oauth/refresh-rotation` | リフレッシュトークンは使い回さない（`reuseRefreshTokens(false)`）。（v0.9）使い回しを見つけたら authorization を丸ごと失効させるのは振る舞いのテストで見る（§7.6） | RFC 9700 §4.14（漏えい時の検知） | **1**（未設定＝既定は使い回し） | 文字列 |
| `oauth/redirect-uri-https` | `redirectUri` は https か loopback（`127.0.0.1`／`[::1]`）だけ。`localhost` とワイルドカードは不可 | RFC 8252 §7.3・RFC 9700 §4.1 | 0 | 文字列 |
| `oauth/implicit-password-grant` | `IMPLICIT`・`PASSWORD` の grant を使わない | RFC 9700 §2.1.2・§2.4 | 0 | 文字列 |
| `web/csrf-disable` | `csrf().disable()`・`csrf(AbstractHttpConfigurer::disable)` を使わない。`ignoringRequestMatchers` は `rules:allow` と理由が要る | CSRF | **1**（再設定2経路を除外） | 文字列 |
| `config/prod-defaults` | 既定の `application.properties` で `spring.jpa.hibernate.ddl-auto=update`・`show-sql=true`・security の `DEBUG` を使わない（開発用プロファイルへ） | 本番で意図せずスキーマ変更・ログに資格情報 | **4**（DEBUG 2行・ddl-auto・show-sql） | プロパティ |
| `config/management-exposure` | （v0.6）既定・`dev` 以外の properties で、actuator の公開は `health`・`prometheus` だけ。health の `show-details`・`show-components` は `never` | env・beans・heapdump 等から資格情報や内部情報が出る（`docs/SLO.md` §6.1） | 0 | プロパティ |
| `config/management-port` | （v0.6）既定の `application.properties` に `management.server.port` を書く（actuator を利用者向けのポートに出さない）。実行時も、管理用ポートが無い・同じなら起動しない（`MetricsConfig`） | 同上 | 0 | プロパティ（ファイル単位） |
| `db/rls-all-tables` | （v0.29）`schema.sql` で作る表（`CREATE TABLE IF NOT EXISTS 名前`）すべてに、`schema-postgresql.sql` の `ALTER TABLE 名前 ENABLE ROW LEVEL SECURITY;` がある。既定の properties で `spring.sql.init.platform=postgresql`、`schema-locations` が `classpath:schema.sql,` から始まり `schema-${spring.sql.init.platform}.sql` も読む。（限界）SQL が PostgreSQL で通るかは見ない（手元の PostgreSQL で確かめた＝`docs/deploy.md` §4） | Supabase の Data API から表が見える（表を足して書き忘れる・設定の行を消すと、既にある DB では起動も通って黙って壁が1枚になる） | 0 | 文書（`DocsSyncRulesTest`） |
| `db/user-rows-expire` | （v0.36）`schema.sql` で作る表（`CREATE TABLE IF NOT EXISTS 名前`）すべてが、`SignupExpiryService` の `DELETE FROM 名前` に出てくるか、利用者に結びつかない表の一覧（`DocsSyncRulesTest.NOT_USER_ROWS`。理由つき）にある。（限界）どの列で利用者を引くかが正しいかは見ない（`SignupExpiryTest` と変異のカナリア＝§7.30） | 登録の画面の約束（約30日で消す。`docs/deploy.md` §12）が、表を足したときに黙って破れる（`SignupExpiryTest` は新しい表を知らないので通る） | 0 | 文書（`DocsSyncRulesTest`） |
| `docs/reviewer-viewpoints` | （v0.37）`.claude/agents/harness-reviewer.md` の「観点」の表と、この文書の §3.2 の表に、同じ観点ID（`review/…`）が1つずつ並ぶ（片方だけにある・同じ表に2度ある・表の中に `| `review/…` |` の形で読めない行がある・表が空・表の見出しが無い、で当たる。飛ばすのは、最初のセルが `観点ID` の見出しの行と、区切りの行だけ）。やめた観点は両方の表から消し、経緯は §7 に書く（打ち消し線で表に残さない）。（限界）「見ること」の中身が食い違っても見ない（`review/docs-sync`） | reviewer に観点を足しても §3.2 に書き忘れ、何を見ているかの全体像が古くなる（PR #39 の reviewer の指摘 Y6 で、5件抜けていた） | 0 | 文書（`DocsSyncRulesTest`。Stop フックは docs だけの変更では流れないので、`/pre-pr` と CI で捕まえる） |
| `db/ca-in-image` | （v0.31）`Dockerfile` の最後の `FROM`（動かす像）で、`USER` を替える前に `src/main/docker/supabase-root-2021.crt` を `COPY` し、`RUN keytool -importcert … -cacerts -file <COPY の行き先>` で足す。そのファイルが CA の X.509 証明書で、期限まで 180 日以上ある。（限界）Supabase が今その CA で署名しているかは見ない（置いた後の起動で分かる＝`docs/deploy.md` §9）。`Dockerfile` を字面で読む（`RUN` の行の続き `\` は見ない） | `verify-full` の起動が、置いた後で初めて止まる（`Dockerfile` は CI で作らない）／CA の期限切れに気づかない | 0 | 文書（`DocsSyncRulesTest`） |
| `config/render-env` | （v0.29）`render.yaml` の環境変数は、値を書いてよいもの（`PLAIN_VALUES`＝`FORWARD_HEADERS_STRATEGY`・`CLIENT_IP_HEADER`・`NODE_VERSION`）だけ `value:`、ほかは `sync: false` か `generateValue: true`。認可サーバの `FORWARD_HEADERS_STRATEGY` は `native`、`CLIENT_IP_HEADER` は `CF-Connecting-IP`（v0.33）。既定の properties に `server.tomcat.remoteip.remote-ip-header=${CLIENT_IP_HEADER:}` の行がある（行頭から・既定は空。v0.33）。（限界）`- key:` の行を字面で読む。読めない書き方（行末のコメント・`key` が先頭でない・1行の `{ key: … }` など）は、黙って見逃さずに当たる（直し方は `- key: 名前` だけの行にする）。`native` がどのサービスにあるかは見ない。`fromService` などの Render の別の入れ方も当たる（使うときに規約を広げる） | 公開のリポジトリに秘密を書く新しい口（`secret/hardcoded` は `src/main` だけを見る）・プロキシの背後でパスキーのログインが RP に戻らない（`docs/test-rp.md` §6.1） | 0 | 文書（`DocsSyncRulesTest`。Stop フックは `render.yaml` だけの変更では流れないので、`/pre-pr` と CI で捕まえる） |
| `web/frame-options-disable` | （v0.11）`X-Frame-Options`（`headers`・`frameOptions`）を外さない。`headers` 全体を外す・`defaultsDisabled()` も同じ（`defaultsDisabled()` の後で `frameOptions` を足し直すなら `rules:allow` と理由）。同じサイトの枠だけ許すなら `sameOrigin()` | RFC 6749 §10.13（ログイン・同意の画面のクリックジャッキング） | 0 | 文字列 |
| `docs/ci-steps` | （v0.27）CI の記録の段（`harness_events.py ci --steps "名前=…"`。何か所あっても全部）の名前が、§2（見出しが `## 2.` で始まる節）の中の `harness-events` と `failed_steps` を含む表の行に `` `名前` `` で書かれている。（限界）行のどこかにあれば通るので、段でない `` `build` `` などと同じ名前の段は見分けない。docs にあって CI から消えた段は見ない | 段を足したのに docs に書き忘れると、レポートの `failed_steps` の名前をたどれない（§7.21。PR #18 で reviewer が見つけた形） | 0 | 文書（`DocsSyncRulesTest`。Stop フックは `src/`・`pom.xml` の変更でしか流れないので、ci.yml・docs だけの変更は `/pre-pr` と CI で捕まえる） |
| `docs/version-sync` | （v0.27）CLAUDE.md で `` `docs/X.md` `` の後に書いた版の要約（同じ行の最初の `vN.M＝`）が、その docs の先頭の数行の版と同じ。同じ docs を指す行は全部見る。参照の後ろは、次の `` `docs/ `` の参照の手前まで。要約を見つけた行が `MIN_SUMMARIES`（3）より少なければ落ちる（`＝` を落とすなど書き方がずれて、黙って何も見なくなるのを防ぐ）。節の版の注記（`§7.11（v0.17）`）・ライブラリの版は要約ではないので見ない。直し方は「どちらが正しいかを確かめて合わせる」（docs の版の上げ忘れもありうる） | docs の版を上げて CLAUDE.md を直し忘れると、CLAUDE.md を読むエージェントが古い版を前提にする（§7.21。PR #4 で reviewer が見つけた形） | 0 | 文書（`DocsSyncRulesTest`。Stop フックは docs だけの変更では流れないので、`/pre-pr` と CI で捕まえる） |
| `docs/adr-sync` | （v0.35）`docs/adr/` の ADR：ファイル名が `NNNN-<小文字・数字・->.md`・README の一覧とファイルが1対1・番号が重ならない・見出しが「状態／背景／決めたこと／比べた案／結果／確かめ方／関連」の順・状態が「提案／採用／やめた／置き換えた（→ NNNN）」で始まり一覧の状態も同じ言葉・置き換え先がある・指しているテスト（`` `XxxTest` ``・`` `XxxTest#メソッド` ``）が src/test にある・docs の節（`` `docs/X.md` §N``）の見出しがある・環境変数（`` `NAME` ``）が `.env.example`・`render.yaml`・既定の properties のどれかにある・ファイル（`` `a/b.js` ``。java・js・ts・md・yml・yaml・json・properties・sql・py・html・sh・crt・xml）がある・一覧に同じ行が2つ無い。ADR が1件も無い、または ADR の「確かめ方」に読める参照が1つも無ければ落ちる（書き方がずれて黙って何も見なくなるのを防ぐ）。（限界）中身（決めたことと今の振る舞いが合うか）は見ない（reviewer の `review/docs-sync`）。節は `§` の直前に docs の場所を書いたものだけ見る。`/` の無いファイル名（`render.yaml`・`Dockerfile`）・`Tests`・`IT` で終わるテストの名前・一覧の「判断」の欄と ADR の題・README の中の参照は見ない | テストの改名・節の振り直し・環境変数の改名で、ADR が指すものが無くなる。ADR を足して一覧を直し忘れる・置き換えたのに古い方の状態を直し忘れる（2026-12-29 利用者の依頼＝ADR を PR のたびの見直しに入れ、直しの漏れを無くす） | 0 | 文書（`DocsSyncRulesTest`。Stop フックは docs だけの変更では流れないので、`/pre-pr` と CI で捕まえる） |
| `docs/rfc-trace` | （v0.11）`docs/rfc-conformance.md` の対応表の各行が、実在して止められていない（`@Disabled` でない）テスト（`クラス名#メソッド名`）か規約のルールID を指す。「テスト」「規約」の行に読めない参照を書かない。扱いが「未」「対象外」なら理由を書く。行の数は `MIN_ROWS` と一致させる（減ったら落ちる。増えたら `MIN_ROWS` を上げさせる＝ラチェット）。`@Test` の無いメソッド・クラスに `@Disabled` も止めたテストとみなす。「未」「対象外」の理由に書いた経路（`oauth2/authorize` 等）は規約とみなさない | 「RFC に沿っている」と書いた根拠が、テストの改名・削除で黙って消えないように（§7.7） | 0 | 文書（`RfcConformanceRulesTest`。名前が `*RulesTest` なので Stop フックでも流れる） |
| `deps/cve-2026-47841` | （v0.22）Spring Security が CVE-2026-47841 の対象の版（6.4.0〜6.4.18・6.5.0〜6.5.11・7.0.0〜7.0.6・7.1.0）のあいだは、その前提を作らない：`src/main/java` で UV を必須（`UserVerificationRequirement.REQUIRED`）にしない・`pom.xml` に Spring Session を入れない・クラスパスにも Spring Session を置かない（推移的な依存）。版は実行時の `SpringSecurityCoreVersion` で見るので、直った版に上げると自然に当たらなくなる | 分散セッションと UV の必須が揃うと、端末を手にした人が UV（PIN・生体）を素通りできる（§7.16） | 0 | 文字列＋実行時の版 |
| `arch/layer` | `web` → `service` → `data` の向きを守る（`data` が `web` を見ない等） | 層の分離 | 0 | ArchUnit 候補 |

### 3.2 推論系（判断が要る）→ `harness-reviewer` の観点

| 観点ID | 見ること | 今の気になる点（v0.1） |
|---|---|---|
| `review/auth-enumeration` | 利用者の有無が応答・時間差で漏れないか。失敗の一部だけ応答を変えたとき、残りの失敗との違いで漏れないか（v0.24）。（v0.32）誰でも登録できる画面を受け付けている間（`SIGNUP_ENABLED=true`）は、利用者名の有無は画面で分かる（2026-12-28 利用者判断＝`docs/deploy.md` §1）。そのときは有無の漏れを指摘しない。false なら今までどおり | `createToken` は存在しない利用者で即 `null`（メール送信の分だけ時間差が出る） |
| `review/reset-token` | 再設定トークンの強さ・保存（ハッシュで持つか）・一回限り・失効・他セッションの無効化 | ~~平文で in-memory の Map に保持~~→ v0.5 で DB にハッシュで保持・利用者ごとに1本（`docs/SLO.md` §7）。再設定後に既存のセッション・トークンを失効させていない |
| `review/key-management` | 署名鍵の生成・保管・ローテーション | ~~起動ごとに RSA 鍵を生成~~→ v0.5 で環境変数 `JWT_SIGNING_KEY` から読む・kid はサムプリント・旧鍵を JWKS に並べられる（`docs/SLO.md` §7）。`app.jwt.allow-ephemeral-key` を本番で true にする抜け道は残る |
| `review/authn-context` | `acr`・`amr` の決め方が確かか | ~~クラス名に `WebAuthn` を含むかで判定（壊れやすい）~~→ v0.12 で型（`WebAuthnAuthentication`）で判定し、パスワード・パスキーそれぞれのテストを足した（§7.8）。~~`amr` は出していない~~→ v0.17 で RFC 8176 の値で出す（§7.11 Q2） |
| `review/credential-store` | パスキー等の資格情報の保存先 | ~~`MapUserCredentialRepository`（in-memory）~~→ v0.5 で DB（`user_credentials`・`user_entities`・6.4 向けに自作）（`docs/SLO.md` §7） |
| `review/token-lifetime` | アクセス・リフレッシュトークンの寿命と、スコープでの延長の妥当性 | `mobile_access` で30日。使い回し（3.1 `oauth/refresh-rotation`）と組み合わさると長命の漏えいになる |
| `review/password-policy` | NIST SP 800-63B（漏えい済みパスワードとの照合・長さ・組み合わせ規則を課さない） | ~~拒否リストが7語だけ~~→ v0.38 で、よく使われるパスワードの一覧（約8千語）と照合（§7.32・ADR 0004）。最短は8文字で、SP 800-63B-4 がパスワードだけのログインに求める15文字を下回る（残り） |
| `review/test-negative` | 守りの分岐に「しないこと」のテストがあるか（CSRF 不一致で変えない、期限切れトークンで再設定しない 等） | テストが起動確認の1件だけ → v0.8 で一部済（§7.5。残りも §7.5） |
| `review/public-repo` | 差分・PR・記録に秘密情報や個人情報が入っていないか | — |
| `review/db-portability` | （v0.27）H2 と PostgreSQL で振る舞いが違いうる変更（トランザクションの中の例外の握りつぶし・ロックの範囲・ALTER や移し替えを PostgreSQL で動かしたか・SQL の方言） | `review/other` から分けた（§7.21。PR #11・#23 の3件） |
| `review/harness-input` | （v0.27）ハーネスに外から入る値（PR 説明・CI のアーティファクト・fork からの実行）を出どころを確かめずに信じていないか・書き込みのトークンの置き場所 | `review/other` から分けた（§7.21。PR #12・#21 の5件） |
| `review/rfc-conformance` | （v0.11）認可・トークン・ディスカバリ・クライアントの設定・ID トークンの中身・（v0.17）パスキーの検証を変える差分で、`docs/rfc-conformance.md` の該当行の扱いと確かめるものが今の振る舞いと合っているか。新しい要件（エンドポイント・パラメータ・グラント）を足したのに行が無くないか | ~~「未」の行（`auth-iss`・`consent`・`id-token-acr`・`userinfo`・`revocation`・`introspection-auth`）＝§7.7~~→ v0.12 で0件（§7.8） |
| `review/authz-boundary` | （v0.37）新しいエンドポイントが `permitAll` に入っていないか、認可の境界（他人のデータを読めないか） | `SecurityConfig` の `permitAll` は2つのチェーンにある。利用者向け（`defaultSecurityFilterChain`）は、ログイン・登録・再設定・エラー・静的ファイルと、`/webauthn/**`・`/login/webauthn/**`。パスキーの登録・削除（`/webauthn/**`）は URL の段では誰でも通し、本人かどうかは Spring の WebAuthn のフィルタに任せる（消せるのは本人だけ＝§7.17）。登録は、自前のフィルタで直近の再認証も求める（§7.13）。管理用（`managementSecurityFilterChain`）は `health`・`prometheus` を全部通し、守りは管理用ポートを外に出さないこと（`docs/SLO.md` §6.1）。未ログインで `GET /webauthn/register` を開いたときの見え方は、まだ決めていない（§7.17 の残り） |
| `review/sensitive-data` | （v0.37）計算系が拾わない形の漏えい（例外メッセージ・画面・URL のクエリにトークンや資格情報を載せる） | 鍵のエラーのメッセージに値を出さない（§7.24）・再設定のリンクをログに出さない（`ResetLinkNotLoggedTest`）・自動で消す処理のログは人数だけ（`docs/deploy.md` §12） |
| `review/test-mutation` | （v0.37）守りの行を足した・変えた差分で、その壊し方が変異のカナリアの一覧（`.claude/hooks/mutations.json`）にあるか。壊すと本当に落ちるかを確かめた形跡があるか。画面の JavaScript を変える差分は、実ブラウザの通し（`e2e/`）で確かめているか | 週1回の定期実行で一覧の全部を流す（§7.22）。PR では、足した分を `run --only` で流す（件数は §7.22 以降の各節に書く） |
| `review/rule-canary` | （v0.37）規約テストを足した・変えた差分に、見本（当たるべき／当たってはいけない）が足されているか | `AuthRulesTest` の規約の見本は `CanaryRulesTest`、`DocsSyncRulesTest` の規約の見本は同じクラスの中に置く（例：`rlsHits`・`userRowHits`） |
| `review/docs-sync` | （v0.37）規約・環境変数・判断が `docs/harness.md`・`CLAUDE.md`・`.env.example`・README・ADR に反映されているか。字面で見られるもの（CI の段の名前・CLAUDE.md の docs の版・ADR の一覧と参照・この表と reviewer の観点のずれ）は規約が見るので、ここでは中身を見る | 規約 `docs/ci-steps`・`docs/version-sync`（§7.21）・`docs/adr-sync`（§7.29）・`docs/reviewer-viewpoints`（§7.31） |

この表の観点ID は、`.claude/agents/harness-reviewer.md` の「観点」の表と同じものを並べる（規約 `docs/reviewer-viewpoints` が見る。v0.37）。`review/other` は表に置かない（観点に足す候補の印）。


## 4. 判断表

| 問い | 案 | 推奨 | 理由 |
|---|---|---|---|
| 規約テストの書き方 | A 文字列とプロパティのテスト（自前の `Violations`）／B ArchUnit／C 両方 | **C** | §3.1 の大半は字面（設定のメソッド呼び出し・プロパティ）＝A が素直で、直し方つきのメッセージも出しやすい。層の向き（`arch/layer`）だけ ArchUnit が向く。依存（`archunit-junit5`）が1つ増える |
| CI 赤のマージ禁止 | A ブランチ保護（必須チェック `build`・最新の main を取り込み済み）／B 運用 | **A** | public なので無料で効く。設定は GitHub の画面で利用者が行う（§6 Q2）。（v0.6）`slo-rules` ジョブ（SLO のルールの食い違い・文法・単体テスト。`docs/SLO.md` §6.2）も必須チェックに足す（2026-10-17 利用者判断・PR #8 Y3 案A。同日ルールセット `main` に設定済み） |
| マージキュー | — | 使わない見込み | 組織が持つリポジトリ向けの機能。個人のリポジトリでは使えない見込み（要確認）。「最新の main を取り込み済み」を必須にして古い main で緑の問題を受ける |
| 記録の置き場所 | 孤立ブランチ `harness-data` | **孤立ブランチ** | コードの PR の差分に混ざらない。公開されるので、事象は要約とルールIDまでにする（§1） |
| （v0.10）収集ルーチンの動かし方 | A GitHub Actions の週1回の定期実行・集計は機械（決まった処理）／B Claude の定期タスクで集めて AI が分析／C スクリプトだけ作り手で回す | **A**（2026-12-11 利用者判断） | テストでき、リポジトリの中で完結し、無料。AI の改善提案は後の段階で別に足す。代償：定期実行のワークフローにだけ `contents: write` を渡す（§8.2） |
| （v0.10）ほかのリポジトリとの共通化 | A まずこのリポジトリに作り、ほかのリポジトリに写すときに共通部分を切り出す／B 最初から共通のリポジトリに作る | **A**（2026-12-11 利用者判断） | 小さく始め、2つ目に写すときに何が共通かを見る。代償：切り出すまでコピーが2つできる |
| （v0.7）フック（`stop_sensors.py`・`harness_events.py`）のテスト | A 標準の `unittest`・一時 git リポジトリ＋偽の `mvnw` で別プロセスとして呼ぶ／B pytest／C テストしない（手で1回通した §7.3 のまま） | **A** | フックは「止めすぎない・止めなさすぎない」の分岐が要で、壊れても Stop の時にしか気づけない（センサーのセンサーが要る）。依存を増やさない（フックも標準ライブラリだけ）。外から呼ぶので中を書き換えても同じテストが効く。流すのは CI の `build` ジョブ（`verify` が落ちても流す。どちらの段で落ちたかは `ci/result` の `failed_steps` に残す＝2026-10-25 利用者判断・PR #9 Y2 案A）と `/pre-pr`。Stop フックでは流さない（`.claude/` を変えるのはまれ。要れば見張る範囲に足す） |

## 5. 段階

| 段階 | 中身 | 状態 |
|---|---|---|
| 0 | `CLAUDE.md`・本書（規約の洗い出し・判断表） | 済（PR#3） |
| 1 | 規約テスト（§3.1 の採用分）・Stop フック・事象の口・CI の事象・`/pre-pr`・`harness-reviewer`（§3.2）。今の違反は §6 Q1 の判断どおりに扱う。**入れたルールは1回わざと破って落ちることを確かめる** | **済**（§7） |
| 2 | テストの土台：MockMvc で CSRF・PKCE 必須・再設定トークンの一回限り／期限切れ・利用者の列挙が漏れないこと、など「しないこと」のテスト | **一部済**（§7.5。残りは §7.5 の末尾） |
| 3 | 収集ルーチン・分析 | **一部済**（v0.10：収集と週次レポート＝§8。改善の提案と人のレビュー・マージ後の不具合の収集は未） |

## 6. 判断（2026-10-06 利用者・Q1〜Q4 すべて案A）

| 問い | 決定 | 段階1での扱い |
|---|---|---|
| Q1 今の違反 | **案A**：秘密情報・ログ・PKCE・リフレッシュトークンの使い回しは段階1で直す。CSRF の除外と既定のプロパティは、理由つきの例外か開発用プロファイルへの移動で扱う | CSRF の除外は、フォームがすべて `th:action`（Thymeleaf が CSRF トークンを自動で埋め込む）なので**例外にせず外す**。既定のプロパティの DEBUG・`show-sql` は `dev` プロファイルへ、`ddl-auto=update` は `users` 表を `schema.sql` に足して `validate` へ |
| Q2 ブランチ保護 | **案A**：main に「PR 必須」「必須チェック `build`」「最新の main を取り込み済み」。（v0.6）必須チェックに `slo-rules` を追加 | GitHub の設定画面で利用者が行う → ルールセット `main` を作成（2026-10-06・利用者）。**2026-10-17 に確認したところ、必須チェックに `build` が無く「最新の main を取り込み済み」も外れていた**（それまで CI 赤でもマージできた。実際のマージはすべて緑）。同日、`build`・`slo-rules` の必須チェックと「最新の main を取り込み済み」を足した（利用者） |
| Q3 設計書が先 | **案A**：今は入れない | 機能を足す運用を決めたときに入れる |
| Q4 PR#3 で公開した、公開すべきでなかった対象スタックの記述（2026-10-06） | **案A**：現行の文書から消すだけ（v0.4）。履歴の書き換え・非公開化はしない | 製品名と版だけで秘密情報ではない。履歴の書き換えは force push が要り、PR の差分・クローンからは消せない。再発は `harness-reviewer` の `review/public-repo` で見る |
| Q5 ほかのリポジトリの名前と、仕組みをどこから持ってきたかの記述（2026-12-11） | **現行のファイルから消すだけ**（利用者判断）。履歴・PR の説明は書き換えない | 履歴から消すには、リポジトリの作り直しか、force push と GitHub Support への依頼（PR の参照は書き換えられない）が要る。それと比べて選んだ。再発は `CLAUDE.md` の public の規則と `harness-reviewer` の `review/public-repo` で見る |

以下は判断を仰いだときの記録。

## 6.1 判断を仰いだ点（記録）

### Q1. 今の違反をどう扱うか

**確認する理由**：§3.1 の候補のうち 6 つは、今のコードに違反がある。直すとアプリの振る舞いが変わる（例：PKCE 必須で既存のクライアントの呼び方が変わる）ので、規約だけでは決まらない。

- **案A（推奨）：秘密情報・ログ・PKCE・リフレッシュトークンの使い回しは段階1で直す。`csrf-disable` と `prod-defaults` は理由つきの `rules:allow` か開発用プロファイルへの移動で扱う**
  - メリット：認証サーバの例として「正しい形」がコードに残る。直す件数は少ない（各1〜8件）
  - デメリット：段階1の PR がアプリの変更を含んで大きくなる
- **案B：今の件数を基準に記録し、増やさない（ラチェット）。直すのは別の PR で**
  - メリット：段階1はハーネスだけの変更で済む
  - デメリット：public の例として、間違った形がしばらく残る
- **案C：違反のあるルールは入れない**
  - メリット：手間が最小
  - デメリット：一番効くルールを落とすことになる

### Q2. ブランチ保護の設定

**確認する理由**：GitHub の設定画面での操作で、こちらからは変えられない。

- **案A（推奨）：main に「PR 必須」「必須チェック `build`」「最新の main を取り込み済み」を設定する**
  - メリット：CI 赤のマージ・main への直接 push を機械で止められる
  - デメリット：1人で回すときも PR を通す必要がある（今もそうしているので実質変わらない）
- **案B：設定しない（運用で守る）**
  - メリット：手間なし
  - デメリット：public で無料で効くものを使わないことになる

### Q3. 「設計書が先」をこのリポジトリにも入れるか

**確認する理由**：機能ごとに設計書を先に作る運用が、このリポジトリにはまだ無い。

- **案A（推奨）：今は入れない。機能を足す運用（要件・設計書の置き場所）を決めたときに入れる**
  - メリット：今のリポジトリの規模（Java 15 ファイル）に見合う
  - デメリット：設計を飛ばした実装を機械では止めない（reviewer だけ）
- **案B：入れる（`docs/design-<名前>.md` を先に作る、を規約にする）**
  - メリット：設計を飛ばした実装を機械で止められる
  - デメリット：小さな変更にも設計書の手間がかかる

## 7. 段階1の as-built（v0.3）

### 7.1 入れたもの

| 部品 | 置き場所 | 備考 |
|---|---|---|
| 規約テスト | `src/test/java/com/example/authserver/rules/`（`AuthRules`・`AuthRulesTest`・`Violations`） | §3.1 の13ルール（v0.6）。違反は file:line・ルールID・直し方・根拠つき。例外はその行の `rules:allow <ID> <理由>` だけ |
| **カナリア** | 同 `CanaryRulesTest` | 各ルールに「当たるべき見本」と「当たってはいけない見本」（v0.6 で 66件）。ルールを書き換えて事実上無効にしても落ちる。見本の違反は記録しない |
| Stop フック | `.claude/hooks/stop_sensors.py`・`.claude/settings.json` | `./mvnw test -Dtest=*RulesTest`。2回まで止める・記録が失われても上限がかかる側へ倒す |
| 事象の口 | `.claude/hooks/harness_events.py` | Stop・pre-pr・reviewer は `.git/harness/events.jsonl`、CI は毎回アーティファクト `harness-events`（30日・`main-red`。`build` ジョブだけ） |
| `/pre-pr`・`harness-reviewer` | `.claude/skills/pre-pr/`・`.claude/agents/` | 観点は §3.2 に `authz-boundary`・`sensitive-data`・`rule-canary`・`docs-sync` を足した |
| （v0.7）フックのテスト | `.claude/hooks/tests/`（`test_stop_sensors.py`・`test_harness_events.py`・土台 `support.py`） | 52件。`python3 -m unittest discover -s .claude/hooks/tests`（CI の `build`・`/pre-pr`）。Stop：見張る範囲・指紋で流し直さない・exit 2 と違反の返し方・連鎖で2回まで・回数が壊れた／消えた／書けないときに上限側へ倒す・記録。事象の口：`main-red` の条件・PR 番号・指紋の重複除け・reviewer の周回・`pr-block` の outcome と `-->` の逃がし |
| 守りのテスト | `OidcClientRegistrationTest`・`PasswordResetFlowTest`・`ResetLinkNotLoggedTest` | 「しないこと」：CSRF トークンが無ければ送らない／変えない、存在しない利用者には送らない、トークンは一度しか使えない、知らないトークンでは変えない、既定のプロファイルでリンクも利用者名もログに出さない |

### 7.2 今の違反の直し方（Q1＝案A）

| ルール | 直し方 | 既存の環境への影響 |
|---|---|---|
| `secret/noop-encoder`・`secret/hardcoded` | クライアントシークレットは環境変数 `OIDC_CLIENT_SECRET` を `PasswordEncoder` で encode（**空・32文字未満・`change-me` のままなら起動しない**）。デモ利用者は `dev` プロファイルで `DEMO_USER_PASSWORD` があるときだけ作る（**既にあれば上書き**） | **`OIDC_CLIENT_SECRET`（32文字以上）が必須になった**。既存の `oidc-client` は**同じ id のまま設定を上書き**する（以前は「無ければ作る」だけで、直した設定が既存の DB に効かなかった）。★**以前の版が既存の DB に作った `user`（パスワードは README で公開されていた）は残る**＝本番の DB では削除するかパスワードを変える（dev では起動時に `DEMO_USER_PASSWORD` で上書きされる） |
| `log/stdout`・`log/sensitive` | SLF4J に。再設定リンクは `PasswordResetNotifier` に渡す（`dev` はログで模擬＝`rules:allow` 理由つき1行、それ以外は送らずリンクも利用者名も出さない） | `dev` 以外では再設定のリンクがどこにも出ない（メール送信は未実装）。リンクの先頭は `APP_BASE_URL`（既定 `http://localhost:8080`＝本番では https の公開 URL を設定する） |
| `oauth/pkce-required`・`oauth/refresh-rotation` | `requireProofKey(true)`・`reuseRefreshTokens(false)` | クライアントは PKCE（S256）が必須に。リフレッシュするたびに新しいトークン |
| `web/csrf-disable` | **例外にせず外した**（再設定のフォームは `th:action` で CSRF トークンが入る） | なし（画面からの送信は今までどおり） |
| `config/prod-defaults` | DEBUG・`show-sql` は `application-dev.properties` へ。`ddl-auto=update` → `validate`（`users` 表を `schema.sql` に足した。テストも `validate` にして、`schema.sql` とエンティティの食い違いを CI で検出） | 本番の起動時に Hibernate が表を変えなくなる。既存の `users` 表（Hibernate が作ったもの）は同じ形 |

### 7.3 わざと破って確かめたこと

ライブラリの既定は、クラス単体の既定（ソースの初期値）で判断せず、このアプリで組み立てた状態で叩いて確かめる（v0.23 で、消す窓口の単体の既定「全部断る」だけを読んで、本人も消せないと読み違えた。`http.webAuthn()` が持ち主の確かめを組み込んでいた）。

テストの道具（要求を送るヘルパー）で例外を捕まえて「失敗」に読み替えない。読み替えると、本番で 500 になる失敗も「断った」としてテストが通る（v0.24 まで、パスキーの登録の失敗がこれで 500 のまま見えなかった＝§7.18）。断ったことは状態コードで確かめる。

わざと破るときは、狙ったテストが**本当に走って落ちた**ことを surefire の報告（`target/surefire-reports/`）で確かめる。`-Dtest='クラス#日本語のメソッド名*'` のような指定は 0 件しか走らないまま `BUILD SUCCESS` になり、「捕まえなかった」と読み違える（v0.21 で起きた）。クラスごと流すか、`Tests run:` が 0 でないことを見る。

| 壊したもの | 結果 |
|---|---|
| 今のツリー（直す前） | `AuthRulesTest` が 18 件で落ちる（棚卸しの件数＋デモ利用者のパスワードの直書き1件） |
| CSRF の除外を戻す | `PasswordResetFlowTest` の CSRF の2件が落ちる |
| 再設定後にトークンを消さない | 「トークンは一度しか使えない」が落ちる |
| `requireProofKey(false)`・`reuseRefreshTokens(true)` | `OidcClientRegistrationTest` と `AuthRulesTest`（`oauth/pkce-required`・`oauth/refresh-rotation`）が落ちる |
| 既定の通知でリンクをログに出す | `ResetLinkNotLoggedTest` と `AuthRulesTest`（`log/sensitive`）が落ちる |
| Stop フックの通し（`LoginController` に `System.out`） | 終了コード 2 で `log/stdout` を返し、`.git/harness/events.jsonl` に違反と `stop-block` を記録。直すと 0 |
| （v0.6）本番の `application.properties` から `management.server.port` を消す／`exposure.include=*` にする | `AuthRulesTest` が落ちる（`config/management-port`／`config/management-exposure`）。`ManagementEndpointTest` はテスト用の設定で動くので、本番の設定はこちらで見張る |
| （v0.6）`MetricsConfig` のコンストラクタから `requireSeparateManagementPort` の呼び出しを消す | `MetricsConfigTest` の「設定が同じポートならアプリの起動そのものが止まる」が落ちる |
| （v0.6）`SliMetricsFilter` の `int status = 500` を `200` にする | `SliMetricsFilterTest` の「途中で例外が出た要求は5xxとして数え…」が落ちる |
| （v0.6）`MetricsConfig` のフィルタの順序を `0`（Spring Security の後ろ）にする | `ManagementEndpointTest` の「管理用ポートでSLIの指標を取れる」が落ちる（jwks を数えられない） |
| （v0.5）`PasswordResetTokenRepository#consume` の `== 1` を `>= 0` に変える | `PasswordResetTokenRepositoryTest` の「一度しか消費できない」と「期限切れは消費できない」が落ちる |
| （v0.7）`stop_sensors.py` の `MAX_BLOCKS` を 3 に／壊れた回数を 0 とみなす／連鎖の途中で書けなくても止める／前回のレポートを消さない／見張る範囲に `docs` を足す | それぞれ `test_stop_sensors` の 3・2・1・1・2 件が落ちる |
| （v0.7）`harness_events.py` の `main-red` を push に限らない／main に限らない／`-->` を逃がさない／指紋の重複除けを外す／周回なしの `--outcome` を最後の周回に限らない／`failed_steps` に failure 以外の段も入れる | それぞれ `test_harness_events`（と `test_stop_sensors`）の 1・1・1・3・1・2 件が落ちる |
| （v0.4）`allowedRedirect` を前方一致に戻す | カナリアの `http://127.0.0.1.attacker.example` と `http://127.0.0.1@evil.example` の2件が落ちる |

### 7.4 判断表との違い・残り

- （v0.4・レビューの指摘）センサーの見逃しを塞いだ：`redirectUri` を前方一致でなく `URI` で解析（`http://127.0.0.1.attacker.example`・`http://127.0.0.1@evil.example` を通さない）／`csrf((c) -> c.disable())`・`CsrfConfigurer::disable`・複数行の `csrf(...)` と複数行のログ引数／プロパティの `${X:既定値}` に秘密を書く形／YAML の設定ファイル（`config/yaml-unscanned`＝読まないので置かせない）／`dev` 以外のプロファイル（`application-prod.properties` 等）にも既定と同じ規則。それぞれカナリアに見本を足した
- **既知の見逃し**（字面の限界。誤検知との兼ね合いで残す）：`DEFAULT_PASSWORD = "…"`・`dbPassword = "…"` のような名前の直書き（`ACR_PASSWORD` 定数と区別できない）／`request.getParameter("token")` のように値を取り出してすぐログに渡す形／`log`・`logger` 以外の名前のロガー／同じファイルの2つ目の `RegisteredClient`（PKCE・ローテーションはファイル単位で判定）／Boot のプロパティでクライアントを登録する `spring.security.oauth2.authorizationserver.client.*`。reviewer の観点（`review/sensitive-data` 等）で補う
- （v0.6）`config/management-exposure`・`config/management-port` は設定ファイルの字面だけを見る。**環境変数での上書き**（`MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE=*` 等）は見えない（既知の見逃し）。管理用ポートが利用者向けと同じ・無い場合だけは、実行時に `MetricsConfig` が止める
- `arch/layer` は ArchUnit を入れず、`import` の字面で判定した（`data` → `web`／`service`、`service` → `web` を禁止）。今の規模（Java 15 ファイル）では依存を1つ増やす理由が弱い。層の規則が増えたら ArchUnit を検討する
- 残り（§3.2 の観点で、今回は直していないもの）：`acr` をクラス名で判定・拒否リストが7語・利用者の列挙の時間差・再設定後に既存のセッションを失効させない。段階2で、観点ごとに直すかどうかを決める
- （v0.5・2026-10-17）再設定トークン・署名鍵・パスキーの保存先を直した。詳細と移行時の影響は `docs/SLO.md` §7

### 7.5 段階2の as-built（v0.8・2026-10-25）

再設定トークン（一回限り・期限切れ・CSRF・存在しない利用者に送らない）は段階1〜v0.5 で入れ済み（§7.1 の守りのテスト・`PasswordResetTokenRepositoryTest`・`ResetConsumeRaceTest`）。v0.8 で、設定値でなく**エンドポイントへの要求で**確かめるテストを足した。

| テスト | 「しないこと」 |
|---|---|
| `AuthorizationCodeFlowTest`（14件） | `code_challenge` が無い・`plain` なら認可コードを出さない／登録の無い `redirect_uri`（別ホスト・パスの足し込み・ホストの前方一致・http・`@` でのホストのすり替え・クエリの足し込み・末尾の `/`・大文字）へは転送しない（400・`Location` なし。RFC 9700 §4.1.3 の完全一致）／`response_type=token`（implicit）ではトークンを出さずリダイレクトもしない／`code_verifier` が無い・違うなら交換しない／トークン要求の `redirect_uri` が認可要求と違えば交換しない（RFC 6749 §4.1.3）／期限切れの認可コードでは交換しない／認可コードは一度しか使えず、二度目が来たら出したトークンも取り消す（RFC 6749 §4.1.2。**取り消しが効くのは introspection・userinfo だけ**で、JWT をローカルで検証する側は `exp` まで受け入れる）／使ったリフレッシュトークンでは出さない（ローテーション）／リフレッシュで元の許可より広い scope は出さない（RFC 6749 §6）／`password` グラントでは出さない／クライアントの認証が無い・公開クライアントのふり・シークレット違いでは交換せず、コードも使い切らない。正しい要求で交換できることも1件（「しないこと」が空振りしていない対照） |
| `LoginTest`（5件） | 存在しない利用者・違うパスワード・無効な利用者（パスワードが正しくても違っても）で同じ応答（`/login?error`）にし、認証しない／CSRF トークンが無い・違うログインは認証しない／ログインの前のセッション ID を使い続けない（セッション固定）。正しい資格情報で認証できる対照も1件 |

わざと破って確かめたこと（コードの二度使い・implicit・password・scope・期限切れは Spring 側の振る舞いで、このリポジトリに壊せる1行は無い）：`requireProofKey(false)`・`reuseRefreshTokens(true)`・`sessionFixation().none()`・既定のチェーンで `csrf().disable()`・`redirectUri` に `https://oidcdebugger.com/debug/evil` を足す、のそれぞれで、狙ったテストが1件ずつ落ちる。

- 判断（PR #15・2026-12-12 利用者判断）：

  | 問い | 案 | 決定 | 理由 |
  |---|---|---|---|
  | Q1 認可の応答に `iss` を付ける変更を残すか | A 残す／B 外して表を「未」に戻す | **A** | 複数の認可サーバを使うクライアントの mix-up を防げる。知らない引数は無視されるので今のクライアントは壊れない。代償：Spring の版を上げるとき、`IssuerAuthorizationResponse` と既定の応答を見比べる |
  | Q2 本番で issuer を固定するか | A 環境変数で固定する（別の PR）／B 今のまま要求のスキーム・Host から決める | **A** | プロキシの背後でも `https` のまま、ホスト名が複数あっても `iss`・メタデータ・ID トークンが同じになる（RFC 9207 §2.4）。代償：本番の設定が1つ増える＝§7.9 |

- 書き方の注意：Spring Authorization Server は認可要求のパラメータを**クエリ文字列からだけ**読む。MockMvc では `param` でなく `queryParam` で渡す（`param` だと `response_type` が無いとして 400）
- クライアントの認証が無い要求は `400 invalid_request`、シークレット違いは `401 invalid_client` になる（どちらもトークンは出さない）。テストは状態コードを固定せず「トークンを出さない・コードを使い切らない」を見る
- 段階2の残り（直すかどうかを観点ごとに決めてから足す。v0.8 の `harness-reviewer` の指摘を含む）：
  - 応答の時間差による利用者の列挙：ログインでは**無効な利用者**で時間差が出る（Spring の `DaoAuthenticationProvider` は、存在しない利用者にはダミーの照合で時間を埋めるが、無効な利用者はパスワード照合の前に拒否する）。再設定の要求（`createToken`）の時間差は §3.2 `review/auth-enumeration`。時間は測っていない（コードを読んだうえでの推論）。→ **2026-10-25 利用者判断：案B＝今のまま**（列挙できるのは無効になっている利用者だけで、パスワードを試す以外の手段も要る。直すなら enabled の確認をパスワード照合の後へ移す）
  - リフレッシュトークンの使い回しを見つけても、今有効なトークンを失効させない（RFC 9700 §4.14.2。テストは「失効させない」を正しいとして固定しないよう、使い回しの後を assert していない）。→ **2026-10-25 利用者判断：案A＝次の PR で入れる**（使い回しを見つけたら同じ authorization を丸ごと失効させる。入れたらテストで「失効させる」を assert する）→ v0.9 で入れた（§7.6）
  - コードの二度使いで取り消したアクセストークンが、JWT をローカルで検証する側では `exp` まで有効（直すなら参照型トークンか寿命を短くする）。→ **2026-10-25 利用者判断：案B＝JWT のまま、寿命が短い（既定5分）ことで受ける**（参照型にするとリソースサーバが毎回 introspection を呼ぶ。寿命を延ばすときはこの判断を見直す）
  - ~~別のクライアントに出した認可コードでは交換しない（RFC 6749 §4.1.3。テスト用に2つ目のクライアントが要る）~~→ v0.11 で入れた（§7.7）
  - パスキーのログイン（`/webauthn/authenticate/*`）の「しないこと」・~~同意画面（`requireAuthorizationConsent`）を通る経路~~（v0.12 で入れた＝§7.8）・再設定後に既存のセッションとトークンを失効させない件（§7.4）

### 7.6 リフレッシュトークンの使い回しを見つけたら失効させる（v0.9・2026-10-25）

§7.5 の残りのうち「使い回しを見つけても、今有効なトークンを失効させない」を直した（利用者判断：案A）。

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| 捨てた古いトークンをどこに覚えるか（データ構造） | A 新しい表 `oauth2_rotated_refresh_token`／B `oauth2_authorization` の `attributes`（JSON）／C Spring の表に列を足す／D 入れない | **A**（2026-10-25 利用者判断） | 主キー（ハッシュ）で引ける・トークンそのものは置かない・authorization を消すとき一緒に消せる・Spring Authorization Server の表の形を変えない。B は LIKE で全件をなめる・Jackson の許可リストの確かめが要る。C は版を上げるときに食い違いやすく、覚えられるのも直前の1つだけ |

- 仕組み：`RefreshTokenReuseDetectingAuthorizationService` が `JdbcOAuth2AuthorizationService` を包む。`save` でリフレッシュトークンが変わったら古いトークンの SHA-256 を表に残す（行は古いトークンの期限まで。入れるときに期限切れの行を消す）。トークンエンドポイントが知らないリフレッシュトークンを引いたとき、表にあれば使い回しとみなして、その authorization を丸ごと消す（アクセストークン・今のリフレッシュトークン・ID トークン）。応答はこれまでどおり `invalid_grant`。ログには authorization の id と登録 id（`registered_client_id`＝内部の UUID。`client_id` ではない）だけを出す（トークンは出さない）。期限切れの行は、ローテーションを保存した**後**（トランザクションの外）で消す（`expires_at` に索引。消した行のロックで別の authorization のローテーションを待たせないため。PR #11 2周目 Y4）
- テスト（`AuthorizationCodeFlowTest`）：使い回しを見つけたら今有効なトークンも失効させる（使い回しの前は introspection で `active=true`、後は今のリフレッシュトークンが `invalid_grant`・アクセストークンが `active=false`、見張りの行も消える）／失効させるのはその許可だけで他の許可は失効させない／古いトークンを introspection（`token_type_hint` なし）に出しただけでは失効させない／表にはトークンそのものを置かずハッシュだけ／知らないリフレッシュトークンでは何も失効させない。同じリフレッシュトークンで同時に来た2本目は使い回しとして失効させる（要求の文脈を2つ作り、どちらもローテーションの前に引いた状態を順に再現する）。`RotatedRefreshTokenRepositoryTest`：同じトークンを二度覚えようとしても失敗しない（500 にしない）／期限切れの行は消す／authorization を消すとその行だけ消える
- わざと破って確かめた：失効させる1行を消す → 「失効させる」が落ちる。ハッシュでなくトークンを保存する → 「失効させる」と「ハッシュだけ」が落ちる。種類（`REFRESH_TOKEN`）の条件を外す → 「introspection に出しただけでは失効させない」が落ちる。見張りの行を消す1行を消す → 「失効させる」が落ちる。保存のときの比べを外す → 「同時に来た2本目は使い回しとして失効させる」が落ちる。`FOR UPDATE` を消す・トランザクションを外す → 「本当に同時に来た2本目は1本目のコミットを待ってから使い回しとして失効させる」（2スレッドとラッチで、1本目の保存をコミットの前で止める）が落ちる。失効の範囲を広げる変異は1行では作れないので「他の許可は失効させない」で見張る
- 既存の環境への影響：表が1つ増える（本番も `schema.sql` の `CREATE TABLE IF NOT EXISTS` で起動時に作られる）。導入前に捨てたトークンは覚えていないので、導入前の使い回しは今までどおり `invalid_grant` だけ
- 知っておくこと：
  - 正しいクライアントが、応答の届かなかったリフレッシュを**後から**同じトークンで再送した場合も、使い回しとみなして失効させる＝利用者はログインし直しになる（RFC 9700 §4.14.2 の意図どおり安全側）
  - **同時に**来た2本の要求（同じトークン）：どちらも検索の時点では「今のトークン」として引けるので、`save` を1トランザクションにして `oauth2_authorization` の行を `SELECT … FOR UPDATE` で取り、この要求が使ったトークン（検索のときに要求の属性へ置く）がまだ今のトークンかを比べる。先に別の要求がローテーションしていたら使い回しとして失効させ、この要求は `invalid_grant`（2026-10-25 利用者判断・PR #11 Y1 案A）。要求の属性は Spring Boot の `RequestContextFilter`（Spring Security より前）が用意する。要求の外（属性が無い）から `save` したときは比べない。同じトークンを二度覚えようとしたときは先の行を残す。保存のトランザクションの中では**失敗する文を出さない**（`INSERT … SELECT … WHERE NOT EXISTS`。PostgreSQL はトランザクションの中で文が1つ失敗すると後続がすべて失敗する＝500 になる。H2 は中断状態にならないのでテストでは再現できない。PR #11 2周目 Y1）
  - リフレッシュと**別の種類の保存**（`token_type_hint=refresh_token` の revocation・認可コードの二度使いによる無効化）が同時に走ると、後から保存した側が行を上書きし、今のトークンを「捨てた」と記録することがある（失われた更新。Spring の保存にもとからある）。結果は安全側（そのトークンを使うと使い回しとして失効する）で、ログに事実と違う「reused」が出うる（PR #11 2周目 Y3＝直さない）
  - トークンエンドポイントが `findByToken` → `save` を同じ要求で呼ぶこと、`save` の例外が HTTP 400 `invalid_grant` になることは、サービスを直接呼ぶテストでは見張っていない（MockMvc の順の使い回しのテストが `invalid_grant` を見ている）
  - Spring の表の行を自前でロックしているので、Spring Authorization Server の版を上げるときは `oauth2_authorization` の `id`・`refresh_token_value` の列と、リフレッシュの処理が `findByToken` → `save` の順に呼ぶことを確かめる
  - 失効は、Spring がクライアントを照合する（要求したクライアントと authorization のクライアントが同じか）**前**に起きる。別の登録クライアントが他のクライアントの古いトークンを出しても失効させる（漏えいの証拠として扱う。2026-10-25 利用者判断・PR #11 Y2 案A）。今はクライアントが1つなので実害はない。クライアントを増やすときに見直す
  - revocation・introspection で `token_type_hint` なしに古いトークンを出しても検知しない（グラントではないため）。`token_type_hint=refresh_token` を付けると検知の対象になる
  - JWT のアクセストークンは、ローカルで検証する側では `exp` まで有効（§7.5 の判断3＝案B）

### 7.7 RFC・OpenID Connect への適合（v0.11・2026-12-12）

「RFC に沿っているか」をレビューの記憶に頼らず、要件ごとに何で確かめているかを表にした（`docs/rfc-conformance.md`）。表は**ガイド**（要件と扱いを読める）で、表が実在するテストと規約を指しているかは**センサー**（`docs/rfc-trace`）で見る。

| 足したもの | 中身 |
|---|---|
| `docs/rfc-conformance.md` | 要件31行。扱いは `テスト`（22）・`規約`（1）・`未`（6）・`対象外`（2）※行数は v0.11 時点 |
| `RfcConformanceTest`（11件） | ディスカバリ（OIDC・RFC 8414 の両方で `issuer` が取りに行った URL と一致し各エンドポイントがその下・`response_types_supported` は `code` だけ・PKCE は `S256` だけ・`password`／`implicit` を示さない・ID トークンの署名に `none` を示さない）／トークン応答に `Cache-Control: no-store`・`Pragma: no-cache`・`token_type=Bearer`（RFC 6749 §5.1）／トークンエンドポイントのエラーは JSON の `error`（§5.2）／ID トークンは JWKS の鍵で署名を検証でき、`iss`＝ディスカバリの `issuer`・`aud`＝クライアントだけ・`sub`・`iat`・`exp`・認可要求の `nonce` を持ち、`nonce` が無い要求では入れない／認可コードの応答に `state` をそのまま返し、登録済みの `redirect_uri` へのエラー（`invalid_scope`）にも `state` を付けてコードは出さない（§4.1.2・§4.1.2.1）／ログイン画面と同意画面（別のフィルタチェーン）に `X-Frame-Options`（§10.13）／認可コードの寿命は10分以内（§4.1.2）／別のクライアントに出した認可コードでは交換しない（§4.1.3。テストの中で2つ目のクライアントを登録する） |
| 規約 `web/frame-options-disable` | §3.1。見本は `CanaryRulesTest`（当たる9・複数行1・複数行を1件に数える1・抑止は当たった行だけ1・報告は当たった文字列の終わりの行1・当たらない3） |
| 規約 `docs/rfc-trace`（`RfcConformanceRulesTest`） | §3.1。見本（壊した表・`@Disabled`（メソッド・同じ行・クラス）・`@Test` の無いメソッド・コメントの中だけのメソッド・同じ名前のクラス・読めない参照で当たる、正しい表と表の外では当たらない）は同じクラスの中に置いた（表の読み方とまとめて変えるため） |
| 観点 `review/rfc-conformance` | §3.2 |

- わざと破って確かめた：既定のチェーンに `headers(h -> h.frameOptions(f -> f.disable()))` を足す → 「ログイン画面は他のサイトの枠に入れさせない」が落ちる。認可サーバのチェーンに足す → 「同意画面は…」だけが落ちる（どちらも規約 `web/frame-options-disable` も当たる）。ID トークンの作成で `nonce` を消す・`iss` を変える・`aud` を広げる → ID トークンのテストがそれぞれ落ちる。表に載せたテストの名前を変える → `docs/rfc-trace` が落ちる
- `no-store`・エラーの形・ディスカバリの中身・別のクライアントのコードは Spring Authorization Server の振る舞いで、このリポジトリに壊せる1行は無い（版を上げたときの見張り）
- 知っておくこと：
  - 認可の応答に `iss`（RFC 9207）は付いていない。表では `未`（発行者が1つのうちは影響が小さい）
  - 別のクライアントに出したコードを交換しようとすると、Spring はそのコードを無効にする（正しいクライアントでも以後は交換できない）。漏れたコードを使われたときに安全側
  - テストを改名・削除したときは Stop フック（`*RulesTest`）でも落ちる。表（`docs/`）だけの変更は Stop フックの見張る範囲（`src/`・`pom.xml`）の外なので、CI と `/pre-pr` の `verify` で見る
  - 表の要約は、RFC の強さ（MUST／推奨）と、このサーバの方針（必須にしたもの）を分けて書く（v0.11 の reviewer 1周目 Y3）
- 残り（表の `未`）：→ v0.12 で6件ともテストにした（§7.8）

### 7.8 対応表の「未」をテストにする（v0.12・2026-12-12）

§7.7 の表で `未` だった6件（`consent`・`userinfo`・`revocation`・`introspection-auth`・`id-token-acr`・`auth-iss`）にテストを足した。表は テスト28・規約1・対象外2（`未` は0）。

| 行 | テスト（`RfcConformanceTest`） | 分かったこと・直したこと |
|---|---|---|
| `consent` | 同意の前には転送もコードもなく、同意したらコードを出す／何も同意しなければ `access_denied` を認可要求の `state` 付きで返す | Spring の振る舞いどおり。テストは利用者名を毎回変える（同意は保存されるので、同じ利用者だと2回目から同意画面が出ない） |
| `userinfo` | アクセストークンで答え、`sub` は ID トークンと同じ／トークンが無い・取り消したトークンには 401 | 同上 |
| `revocation` | 認証なし・別のクライアントでは取り消さず、自分のクライアントなら取り消せる | 同上 |
| `introspection-auth` | 認証なしには 401 で答えない | 同上 |
| `id-token-acr` | パスワードでログインしたら Password、パスキーなら PublicKey の `acr` | **不具合を見つけて直した**（下） |
| `auth-iss` | 認可の応答（コード・エラー）に `iss`＝発行者（issuer を設定していないので、要求のスキーム・Host から決まる。本番で固定するかは PR で確認）、メタデータに `authorization_response_iss_parameter_supported: true`（OIDC・RFC 8414 の両方） | **入れた**（下） |

- **パスキーの利用者はトークンを受け取れなかった**：Spring Authorization Server は認可を `oauth2_authorization` に保存するとき、ログインした認証（principal）を Jackson で JSON にする。Spring Security 6.4 には `WebAuthnAuthentication` の mixin が無いため、「allowlist に無い」として認可コードの段で失敗していた（パスワードのログインでは起きない）。→ `WebAuthnJacksonModule`（mixin：利用者名・user handle・表示名・権限だけを保存し、認証の詳細は保存しない）を、`JdbcOAuth2AuthorizationService` の ObjectMapper（既定と同じ `SecurityJackson2Modules`・`OAuth2AuthorizationServerJackson2Module` に足しただけ）に入れた。あわせて `acr` の判定をクラス名の文字列から型（`instanceof WebAuthnAuthentication`）にした
  - 既存の DB への影響：表の形は変わらない。パスワードの利用者の行は今までと同じ JSON。保存する JSON の形は `WebAuthnJacksonModuleTest` が見本で固定している（読み戻し・書く形・詳細や IP を含まない）。Spring Security の版を上げて Spring 側に同じ mixin が入っても、後から登録する自前のものが勝つので食い違わない。自前のものを外すときは、**外す前に見本が新しい mixin で読めることを確かめる**（読めないと、使っている途中の認可コード・リフレッシュトークンを持つパスキーの利用者が失敗する。v0.12 reviewer Y3）
- **`iss`（RFC 9207）**：Spring Authorization Server 1.4 は付けないので、認可エンドポイントの応答の処理（`IssuerAuthorizationResponse`）を差し替えた。中身は Spring の既定の応答と同じ形に `iss` を足しただけで、転送先が確かめられていないエラー（登録の無い `redirect_uri` 等）は既定どおり転送せず 400。クライアントは知らない引数を無視するので、今のクライアントには影響しない
- **認証なしの機械の要求に 401 を返す**：`Accept` の無い（`*/*`）要求で、認証の要るエンドポイント（userinfo・revoke・introspect）を認証なしに呼ぶと、ログイン画面への 302 になっていた（`SecurityConfig` の `MediaTypeRequestMatcher(TEXT_HTML)` が `*/*` にも当たる）。RFC 7662 §2.3・RFC 7009 §2.2.1・RFC 6750 §3.1 は 401 を求めるので、`*/*` を当てないようにした（v0.12 reviewer Y2 案A）。ブラウザは `text/html` を明示して送るので、ログイン画面への転送は変わらない。テストは `Accept: application/json` と `Accept` なしの両方で 401 を見る
- わざと破って確かめた：mixin を外す → パスキーの `acr` のテストが allowlist の例外で落ちる。パスキーの判定を外す → パスキーの `acr` が落ちる。`iss` の応答の処理を外す → `iss` のテストが落ちる。エラーの処理で転送先の確認を外す → 既存の「登録の無い redirect_uri へは転送しない」が落ちる。エラーで `state` を付けない → `access_denied` と `invalid_scope` のテストが落ちる。`*/*` を当てない設定を外す → userinfo・revocation・introspection の「Accept なしでも 401」が落ちる。ログイン画面への転送の設定（`defaultAuthenticationEntryPointFor`）を外す → 「未ログインのブラウザはログイン画面へ転送し…」が落ちる（v0.12 reviewer 2周目 Y1）。なお、`setUseEquals(true)` と、無視する種類に `text/html` を足す変異では、ブラウザの Accept でも `/login` への 302 のままで落ちなかった（前者はブラウザの Accept に `text/html` がそのまま入っているため。後者は、どの入口にも当たらない要求が最初に登録した入口＝ログイン画面へ落ちるためと見ているが、確かめていない）。同意・userinfo・revocation・introspection は Spring の振る舞いで、壊せる1行は無い

### 7.9 発行者（issuer）を設定で固定する（v0.13・2026-12-12）

§7.8 の Q2（利用者判断：案A）。これまでは issuer を設定しておらず、`iss`・メタデータ・ID トークンの `iss` が要求のスキームと Host から決まっていた。

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| 値をどこから取るか | A 新しい `APP_ISSUER`、無ければ `APP_BASE_URL`／B `APP_ISSUER` だけ（無ければ起動しない）／C `APP_BASE_URL` だけ | **A**（実装の判断。戻せる） | ふつうは公開 URL＝issuer なので、今 `APP_BASE_URL` を設定している環境は設定を足さずに動く。分けたいときだけ `APP_ISSUER` を足す。B は今のデプロイが設定を足すまで起動しなくなる。C は分けられない |
| どこで止めるか | 起動のとき（`requireValidIssuer`） | — | issuer が無い・絶対 URL でない・https でない・クエリ／フラグメントがある（ここまで RFC 8414 §2）、利用者情報・パス（末尾の `/` を含む）がある（**方針**）なら起動しない。間違った issuer で動くと、クライアントは `iss` の比較で全部失敗する。拒むときのメッセージに値は入れない（利用者情報つきの値でパスワードがログに出ないように） |
| パスつきの issuer | A 拒む／B 許す | **A**（実装の判断。戻せる） | SAS 1.4 はパスつきの issuer ではエンドポイントを issuer のパスの下に示すが、このサーバは根元でしか受けないので動かない。要るときに受け口ごと入れる |
| http を許す範囲 | A フラグ `app.issuer-allow-http-loopback` が true のときだけ loopback を許す（`dev` とテストの設定ファイルで true、本番の設定ファイルは false と明示）／B どの設定でも loopback を許す／C コードでプロファイルを見て `dev` 以外では無視する | **A**（実装の判断。戻せる） | B だと本番でも `http://localhost` の issuer で起動してしまう（RFC 8414 §2 より緩い例外を本番に持ち込まない）。C はテストが `dev` のプロファイルを使っていないので仕組みが増える。代償：環境変数 `APP_ISSUER_ALLOW_HTTP_LOOPBACK=true` を置けば本番でも有効になる（運用者が明示したときだけ。README に「本番では設定しない」と書いた） |

- 設定：既定 `app.issuer=${APP_ISSUER:${APP_BASE_URL:}}`。`dev` は `http://127.0.0.1:8080`（§7.10 で `http://localhost:8080` に変えた。パスキーの RP ID・デモのクライアントの `redirect_uri` と同じホスト。再設定リンクの既定も同じにし、README の手順も `127.0.0.1` にした）。テストは `http://localhost`（MockMvc の既定の要求と同じ）。http の loopback を許すのは `dev` とテストだけ
- テスト：`RfcConformanceTest#発行者は設定で固定し要求のHostやスキームでは変わらない`（別の Host・https で来ても、メタデータの `issuer`・エンドポイント・認可の応答の `iss`・ID トークンの `iss` が同じ）、`OidcClientRegistrationTest` の4件（形が違えば起動しない・http の loopback はフラグのあるときだけ・Bean が確かめてから設定する・本番と `dev` の設定ファイルの値）、拒むときのメッセージに値が入らないこと。表（`docs/rfc-conformance.md`）に `issuer-fixed` を足した（行数の下限 `MIN_ROWS` を 32 に上げた。上げ忘れたら `docs/rfc-trace` が止めた）
- わざと破って確かめた：`AuthorizationServerSettings` に issuer を渡さない → 別の Host のテストが落ちる。（`harness-reviewer` の指摘で直した後）Bean で確かめない／http の loopback のフラグを見ない／拒んだ値をメッセージに入れる／パスを確かめない → どれも `OidcClientRegistrationTest` が落ちる
- `harness-reviewer`（1周目）：🔴2件（対応表の行が RFC の要件と方針・緩い例外を分けていない・`APP_BASE_URL` の説明が古い）と🟡5件（パスつきの issuer・本番でも http の loopback を許す・拒んだ値をメッセージに入れる・Bean の呼び出しと本番の設定をテストが見ていない・`dev` の `127.0.0.1` と README の `localhost` の食い違い）を直した。🟡1件（パスキーの RP ID・origin が `127.0.0.1` の定数のまま＝前からある）は範囲の外として PR で判断を仰ぐ
- `harness-reviewer`（2周目）：🔴1件（`APP_BASE_URL` が「`APP_ISSUER` があれば要らない」と読める。再設定リンクのために本番では要る）と🟡2件（http の loopback を許す既定値と scheme の確かめを壊しても落ちない・「`dev` とテストのプロファイルだけ」は実際は設定ファイルの中身で決まる）を直した。本番の設定ファイルに `app.issuer-allow-http-loopback=false` を明示してテストで見る、`ftp://localhost` を不正な値に足した。わざと破って確かめた：本番の設定を true にする／scheme を確かめない → どちらも `OidcClientRegistrationTest` が落ちる
- 既存の環境への影響：**本番で `APP_ISSUER` も `APP_BASE_URL` も無いと起動しない**。`APP_ISSUER` が無いとき、`APP_BASE_URL` が `http://` のまま（loopback も）・パスや末尾の `/` があっても起動しない。`APP_ISSUER` を設定しても、再設定リンクのために `APP_BASE_URL` は今までどおり要る（無いと `http://localhost:8080`）。issuer の値が今と変わると、今出ているトークン（`iss` が古い値）はクライアントの検証で通らなくなるので、今クライアントが見ている URL と同じ値にする
- 利用者の判断（PR #16・2026-12-12）：

  | 問い | 案 | 決定 | 理由 |
  |---|---|---|---|
  | Q1 パスキーの RP ID・origin を issuer に合わせるか（今は `127.0.0.1` の定数で、本番のホストではパスキーが使えない） | A issuer のホストから作る（別の PR）／B 専用の環境変数を足す／C 今のまま | **A** | ログイン画面と issuer は同じホストにあるので、設定を1つに寄せれば食い違わない。RP ID は登録済みのパスキーが使えるドメインを決めるので戻しにくい＝§7.10 |

- 知っておくこと：エンドポイントの URL（メタデータ）も issuer から作られるので、プロキシの背後で forward-headers を設定しなくても `https` のまま出る。（v0.26 で追記）ただし、パスキーのログインの戻り先（保存した要求の URL）は受けた要求の scheme・Host から組むので、プロキシの背後では forward-headers が要る。無いとパスキーでログインしても RP に戻らない（`docs/test-rp.md` §6.1）。再設定リンク（`APP_BASE_URL`）は今までどおり別に使う

### 7.10 パスキーの RP ID・origin を issuer から作る（v0.14・2026-12-12）

§7.9 の Q1（利用者判断：案A）。これまでは `SecurityConstants` の定数（RP ID `127.0.0.1`・origin `http://127.0.0.1:8080`）で、本番のホストではパスキーが使えなかった。

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| どう作るか | `WebAuthnRelyingParty.fromIssuer`：RP ID＝issuer のホスト（ポートなし。IPv6 は角括弧を外す）、origin＝issuer のスキーム・ホスト・ポート（既定のポート 443・80 は書かない＝ブラウザが送る origin の形） | — | issuer は起動のときにパスなしと確かめ済み（§7.9）なので、origin は issuer そのものになる。値の元は確かめ済みの `AuthorizationServerSettings` から取る（設定を2度読まない） |
| `dev` の issuer（§7.9 で `http://127.0.0.1:8080` にした） | A `http://localhost:8080` にする／B `127.0.0.1` のままにし、IP アドレスでは動かないと書く | **A**（実装の判断。`dev` だけで戻せる） | WebAuthn の RP ID はドメイン名だけで、IP アドレスは使えない。Chromium（Playwright・仮想の認証器）で確かめた：`http://127.0.0.1` の画面から RP ID `127.0.0.1` で作ると `SecurityError: This is an invalid domain`、`http://localhost` から `localhost` なら作れる。つまり **`dev` のパスキーは前から Chrome で動いていなかった**。デモのクライアントの `redirect_uri` は `127.0.0.1` のまま（RFC 8252 §8.3 は redirect_uri に `localhost` でなく loopback の IP を勧める。issuer のホストとは別） |
| issuer のホストが IP アドレスのとき | A 起動のときに警告のログを出す／B 起動しない | **A**（実装の判断。戻せる） | issuer としては正しい（OIDC は動く）ので、パスキーのためだけに止めない |
| 大文字のスキーム・ホスト | A 起動しない（`requireValidIssuer`）／B パスキーの側で小文字にする | **A**（実装の判断。戻せる） | ブラウザが送る origin と RP ID は小文字。B だと `iss` は大文字のままで食い違いが残る |

- テスト：`WebAuthnRelyingPartyTest`（作り方の6例・IP アドレスの見分け・ログインと登録のオプションの RP ID が設定した issuer のホスト＝テストでは `localhost`・`SecurityConfig` が作ったものを渡していること＝字面）、`WebAuthnRelyingPartyIssuerTest`（issuer を `https://auth.example.test` にすると RP ID がそれになる＝定数の `localhost` に戻すと落ちる）、`OidcClientRegistrationTest` に大文字の issuer
- わざと破って確かめた：RP ID に定数を渡す／既定のポートを origin に残す／IPv6 の角括弧を外さない → どれも `WebAuthnRelyingPartyTest` が落ちる。（`harness-reviewer` の指摘で直した後）RP ID を定数の `localhost` に戻す／origin に RP ID を渡す／IPv6 を IP アドレスと見ない／大文字を確かめない → どれも落ちる
- `harness-reviewer`（1周目）：🔴1件（`.env.example` にパスキーのことが無い）と🟡3件（IP アドレスの RP ID・`localhost` の定数に戻しても origin の渡し方を壊しても落ちない・大文字のホスト）を直した。IP アドレスの件は、指摘を受けて Chromium で確かめてから直した。2周目：🔴0件・🟡3件（判断の表が空行で切れていた・`.env.example` に小文字の条件が無い・対応表の版の行）を直した
- 見張っていないこと：origin がフィルタで本当に比べられるかは、振る舞いでは確かめていない（署名つきの attestation が要る）。作り方は単体のテスト、渡し方は字面のテストで見ている
- 既存の環境への影響：`dev` は `http://localhost:8080` で開く（README の手順も戻した）。`dev` で `127.0.0.1` に登録したパスキーは、もともと Chrome では作れなかった。本番は今までパスキーが使えなかったので、引き継ぐものは無い。**issuer のホストを後から変えると、登録済みのパスキーは使えなくなる**（RP ID が変わるため。README に書いた）

### 7.11 パスキーの検証の異常系テストと `amr`（v0.17・2026-12-19）

パスキーまわりで決めないと進めない点を4つ、利用者に判断してもらった（2026-12-19 利用者判断・4件とも案A）。この版で入れたのは Q2・Q3 と、検証の異常系テスト。Q5（UV）は PR の途中で確認した（下）。Q1・Q4 は別の PR にする。

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| Q1 登録するときの本人確認の強さ（今はログイン済みのセッションなら登録できる。パスワードを盗んだ攻撃者が自分のパスキーを足せる） | A 登録の直前にパスワードを入れ直す（直近5分以内のログインなら省く）／B メールの OTP を必ず求める／C 今のまま | **A**（別の PR） | メールの仕組みが要らず、すぐ入れられる。席を離れた隙や盗まれたセッションでの登録を防げる。パスワードそのものを盗まれた場合は防げないので、B と登録後の通知はメールの仕組みを作るときに足す（戻せる） |
| Q2 ID トークンの `amr` / `acr` | A `acr` は今のまま・`amr` を RFC 8176 で足す（パスワード `["pwd"]`・パスキー `["pop","user"]`）／B `acr` を `phr` 等に変える／C 今のまま | **A** | 今の `acr` に頼っているテスト用 RP を壊さない。`pop` なら、同期パスキーか端末に閉じた鍵か（`hwk`／`swk`）を決めずに済む。アプリは `acr` が PublicKey かで判定し、`amr` は参考の情報として扱う。**注**：RFC 8176 §2 の `user` は「利用者がいることの確認」（WebAuthn の UP）で、UV（生体・PIN）ではない。判断のときの説明はここを取り違えていた（harness-reviewer の指摘）。Q5 で UV を必須にしないことにしたので、`["pop","user"]`（UP は必ず確かめる）のままで定義と合う |
| Q3 attestation を求めるか | A 求めない（`none`）／B `direct` と AAGUID の許可リスト | **A** | 同期パスキーも含めて誰でも登録できる。後から変えても影響は新しく登録する分だけ。**Spring Security 6.4 の既定は `direct` だった**ので `none` にした（検証で信頼の連鎖は見ていなかったので、断られていた登録は無い） |
| Q5 UV（生体・PIN による本人の確認）を必須にするか | A 必須（`required`）／B Spring の既定のまま（`preferred`） | **B**（2026-12-19 利用者判断） | 最初は確認せずに `required` にしていた（引き継ぎの検証項目「UP / UV を確認」を、UV も必須と読み違えた）。WebAuthn は UP だけを必須にし、UV を求めるかは RP が選ぶ。決めていない仕様を入れていたので戻した。登録・認証の `uv_initialized`（UV をしたか）は保存されるので、後で必須にするときの材料は残る |
| Q4 利用者を識別する ID（`users` の主キーも ID トークンの `sub` も `username`。パスキーの表とは `user_entities.name = username` で結びつく） | A `users` に変わらない内部 ID（UUID）を足し、`sub` とパスキーの紐づけをその ID にする／B `username` は変えられないものと決める | **A**（別の PR） | OIDC は `sub` が変わらないことを求める。本番に利用者がいない今が一番安く直せる。範囲が広いので分ける |

Spring Security 6.4.1 の `Webauthn4JRelyingPartyOperations` を読んで分かったこと（テストで確かめた）：

| 項目 | 既定の振る舞い | この版 |
|---|---|---|
| type・origin・rpIdHash・UP・署名 | webauthn4j が確かめる | そのまま。テストで固定（Spring の版を上げたときの見張り） |
| challenge を1回で消す | 登録・認証のフィルタが、セッションから読んだ時点で消す（検証の前＝失敗しても消える） | そのまま。テストで固定 |
| UV | `preferred`。UV の無い応答も通る | そのまま（Q5）。UV なしでも通ることをテストで固定 |
| challenge の期限 | オプションに `timeout`（5分）を書くだけで、サーバは確かめない | **challenge の先頭 8 バイトに発行時刻を入れ、5分を過ぎたら断る**（下） |
| attestation | `direct` | **`none`**（Q3） |

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| 期限をどう足すか | A `WebAuthnRelyingPartyOperations` の Bean（`PasskeyRelyingPartyOperations`）で既定の実装を包み、オプションを customizer で変える／B フィルタを自作して差し替える | **A**（実装の判断。戻せる） | 6.4 の DSL は Bean があればそれを使う。フィルタは DSL の中で作られ、セッションの置き場所を差し替える口が無い。RP ID・origin もこの Bean に渡す（DSL の `rpId` 等は Bean があると使われないので消した） |
| 期限の持ち方 | A challenge に発行時刻を入れる／B 発行時刻を別の表・メモリに置く | **A**（実装の判断。戻せる） | 比べる challenge はサーバのセッションに置いたオプションのもので、利用者は書き換えられない。表もメモリの掃除も要らない。比べるのはミリ秒の精度（`期限ちょうどのchallengeならログインできる`で見ている） |

- テスト：`PasskeyVerificationTest`（25件）・`PasskeyRelyingPartyOperationsTest`（3件・challenge の形と未来の時刻）。`SoftwareAuthenticator`（テスト用のソフトウェアの認証器・ES256・attestation は none）で本物と同じ形の応答を作り、1か所ずつ壊して送る。登録しない・ログインさせない（401・セッションに認証が残らない）・署名カウンタを変えない、を assert する。時計は `Clock` の Bean で差し替える。`amr` は `RfcConformanceTest` に2件（値は定数でなく文字で書く）。`docs/rfc-conformance.md` に `id-token-amr` と WebAuthn の7行を足した（43行）
- わざと破って確かめた：（最初の形で）UV を `preferred` に戻す → UV の4件が落ちた。Q5 で既定に戻した後は、UV を `required` にすると UV なしの2件とオプションの2件が落ちる。期限の確認を外す → 期限の2件が落ちる。attestation を `direct` に戻す → オプションの1件が落ちる。`amr` を `List.of` のまま入れる（最初に書いた形）→ 認可の保存を読み戻すところで Jackson の allowlist に無い型として落ち、リフレッシュ・userinfo・取り消し・introspection の既存のテスト15件が落ちた（ArrayList にして直した。§7.8 と同じ種類）。type・origin・rpIdHash・署名・challenge の使い回しは Spring 側の処理で、こちらに壊せる1行は無い（テストは版を上げたときの見張り）
- §7.10 の「見張っていないこと：origin がフィルタで本当に比べられるか」は、`許していないoriginの応答では登録しない`・`…ログインさせない`で振る舞いでも確かめるようになった
- 既存の環境への影響：attestation を求めなくなる（登録の画面で認証器の情報を出す確認が出なくなることがある）。challenge は5分で使えなくなる（オプションの timeout と同じなので、ブラウザの待ち時間より先に切れることは無い）。ID トークンに `amr` が増える
- ガイドとセンサーの見直し（`/pre-pr` 3.5。この版から毎回。2026-12-19 利用者判断）：

  | 見つけたこと | 案 | 決定 | 理由 |
  |---|---|---|---|
  | `amr` の `List.of` を、パスワードの経路の既存テストが「たまたま」捕まえた（パスキーの経路だけなら見逃していた） | A パスキーの経路の読み戻しのテスト（`パスキーでログインした認可は保存から読み戻せる`）／B `.claim(` に `List.of` 等を渡すと落とす字面の規約 | **A**（この版で入れた） | 不具合は `.claim("amr", 定数)` で、定数の中身が `List.of` だった。B では見えない。A は型を問わず落ちる（パスキーの経路だけ壊すと、このテストだけが落ちることを確かめた） |
  | `amr` の `user` の意味を取り違えた（RFC 8176 では UP）。テストは値を見るだけで、意味の取り違えは reviewer だけが捕まえた | A reviewer の観点 `review/rfc-conformance` に「登録簿の値は定義の文言まで照らす」とパスキーの検証を足す／B 今のまま | **A**（この版で入れた） | 値の意味は字面では判定できない。対応表の要約に RFC の定義を書く運用と合わせて reviewer が見る |
  | パスキーの守り（期限・1回限り）を、ガイドが書いていなかった | `CLAUDE.md` の「守ること」に足す | 入れた | 後から customizer を消す変更を、書く前に止める |
  | `harness-reviewer` をクラウドのセッションで呼べなかった | `/pre-pr` に代わりの頼み方を書く | 入れた | 定義ファイルを汎用のエージェントに読ませれば同じ手順で回る |
  | 仕様の判断（UV を必須にする）を、決めないまま入れていた。PR の判断事項を聞かれて初めて利用者が気づいた | `/pre-pr` 3.5 に「入れた振る舞いが、決めてもらった判断か仕様の要件に結びついているか（自分の解釈で足した制限が無いか）」を足す | 入れた | 引き継ぎの資料の読み方で仕様を足していた。利用者に見える振る舞いは、根拠（決定か要件）を言えるものだけにする |
  | 守りの分岐（challenge の形・未来の時刻）をどのテストも通っていなかった（reviewer の指摘） | A 単体のテストを足す（この版）／B 変異テスト（PIT 等）を CI に入れ、通らない分岐を機械で見つける | **A** をこの版で。B は入れない（2026-12-19 利用者判断・案B＝今のまま） | B は見逃しを機械で見つけられるが、CI の時間が延び、閾値の運用が要る。今回も reviewer（`review/test-mutation`）と「わざと破って確かめた」で見つかった。守りの分岐が増えてきたら見直す（後から入れられる） |

- 残り（この版では直していない）：
  - （登録の検証に失敗すると 500 になっていたのは v0.24＝§7.18 で 400 にした）
  - （パスキーを消す窓口の認可は v0.23＝§7.17。Spring Security 6.5 の確かめに任せ、テストで固定した）
  - （Spring Security は v0.22 で 6.5.11 に上げ、CVE-2026-47841 の前提を規約で見張る＝§7.16）
  - （Q1 は v0.19＝§7.13、Q4 は v0.20＝§7.14 で入れた）

### 7.13 パスキーを登録する前の再認証（v0.19・2026-12-19）

§7.11 の Q1（利用者判断・案A）を入れた：登録の直前にパスワードを入れ直す。直近5分以内にログインしていれば省く。席を離れた隙や盗まれたセッションで、他人のパスキーを足されるのを防ぐ。パスワードそのものを盗まれた場合は防げない（メールの仕組みを作るときに OTP と登録後の通知を足す＝Q1 の理由のとおり）。

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| 「直近のログイン」の時刻をどこに持つか | A セッション（`RecentAuthentication`）／B 表を作る | **A**（実装の判断。戻せる） | 直近の判定は5分なので、セッションの寿命の中で足りる。表を作らない。記録するのはパスワードとパスキーのログイン（認証の型で絞る）と入れ直しの成功 |
| どの窓口で確かめるか | A 登録のオプション（`POST /webauthn/register/options`）だけ／B 登録の本体（`POST /webauthn/register`）も | **A**（実装の判断。戻せる） | 登録の本体は、オプションで出した challenge（期限5分・1回限り＝§7.11）が無ければ通らない。B だとオプションを受け取った後に5分を過ぎると、challenge の期限内でも登録が失敗する |
| 直近でないときの応答 | 403 と `{"error":"reauthentication_required","reauthenticate":"/reauthenticate"}`。画面（`index.html`）は `/reauthenticate` へ送る | — | このサーバの画面だけが呼ぶ窓口。入れ直しの画面は、ログイン中の利用者のパスワードだけを確かめる（利用者名は受け取らない・CSRF あり） |
| 5分ちょうど | 直近に含める（未来の時刻は含めない） | — | challenge の期限（§7.11）と同じ扱い |

- パスキーのログインのセッションの扱い：パスワードのログインと揃える。`SecurityConfig.sameSessionHandlingAsPasswordLogin` で、パスワードのログインと同じ `SessionAuthenticationStrategy`（ID の付け替え・CSRF トークンの作り直し）とログイン成功のイベントの出し先を、組み上がったチェーンのパスキーのログインのフィルタに渡す。フィルタが1つでなければ起動を止める（Spring を上げて形が変わったら気づく）
- テスト：`ReauthenticationTest`（パスワードでログインした直後は通る・5分ちょうどは通り過ぎたら 403・ログインの記録が無いセッション・未ログイン・未来の時刻・入れ直しで通る・違うパスワード・他人のパスワード・無効にされた利用者・CSRF なし・未ログインの入れ直しはログインへ・パスワードとパスキー以外のログインは記録しない）、`PasskeyVerificationTest`（パスキーでログインした直後は通る・5分を過ぎたら 403・5分を過ぎてもパスワードを入れ直せば通る・オプションの後に直近でなくなっても challenge の期限内なら登録できる・パスキーのログインでセッション ID を付け替える）。登録のオプションを取る既存のテストは、直近にログインした記録をセッションに置いてから呼ぶ
- わざと破って確かめた（どれも上のテストが落ちる）：パスキーのログインのイベントの出し先を渡さない／`SessionAuthenticationStrategy` を渡さない／再認証の確かめを外す／入れ直しでパスワードを確かめない／入れ直しで無効な利用者を確かめない／記録を認証の型で絞らない／5分ちょうどを直近に含めない／未来の時刻を直近に含める
- `harness-reviewer`（1周目）：🔴1件（入れ直しで無効な利用者を確かめる分岐にテストが無い）と🟡5件（公開の文書の書き方・根拠の引き方・記録を認証の型で絞る・パスキーでログインした人の入れ直しのテスト・版の要約の書き損じ）を直した
- 残り：
  - 入れ直しの失敗の回数の制限（今はログインにも無い。ログインと一緒に決める）（→ v0.34 でログインと同じ仕組みで数えるようにした＝§7.28）
  - パスキーだけの利用者（パスワードを持たない）を作るときは、入れ直しをパスキーでもできるようにする（今は全員がパスワードを持つ）
  - パスキーを消す窓口にも再認証を求めるか → v0.23 では求めない（§7.17 の案B として残した。後から足せる）
  - ログインの方法を足すとき（remember-me 等）は、`RecentAuthenticationRecorder` で「直近の本人確認」として記録してよいかを決める（今はパスワードとパスキーの型だけを記録する）

### 7.14 変わらない内部 ID と `sub`（v0.20・2026-12-19）

§7.11 の Q4（利用者判断・案A）を入れた。今までは利用者名（ログインに使う名前）が、`sub`・認可と同意の `principal_name`・パスキーの `user_entities.name` を兼ねていた。利用者名を変えると、アプリから見て別人になり、パスキーと同意も結び付かなくなる（OIDC Core §2 は `sub` をほかの利用者に割り当て直さないことを、§5.7 は `sub` と `iss` の組が RP の頼れる変わらない識別子であることを求める）。

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| D1 内部 ID をどこまで使うか | A ログインした後の利用者の名前（`Authentication#getName`）を内部 ID にする／B トークンの `sub` だけ差し替える | **A**（2026-12-19 利用者判断） | `sub`・`principal_name`・`user_entities.name` がひとつの変わらない値になる。B は同意とパスキーが利用者名に残り、変えると壊れる |
| D2 ID の形 | A ランダムな UUID（v4）／B 時刻つき（v7） | **A**（同上） | 推測できず、作った時刻も漏れない（`sub` はアプリに保存される） |
| D3 すでにある DB | A 起動時に足りない分を埋める（`InternalUserIdMigration`）／B Flyway 等を入れる／C 作り直してもらう | **A**（同上） | 何度動かしても同じ結果で、作る量が小さい。利用者名で保存した利用者の認可・同意は消す（保存した JSON にも利用者名が入っている）＝もう一度ログインと同意が要る。起動のたびに動くので、内部 ID を指す行とクライアントの認可（`client_credentials`）は残す（テストで固定）。本番に利用者がいない今なら影響は無い |
| D4 端末のパスキーの一覧に出る名前 | A 利用者名のまま／B 内部 ID が出る | **A**（同上） | 利用者から見た変化を無くす。ブラウザに渡すオプションの `user.name`・`displayName` だけを利用者名にし、保存する `user_entities.name` は内部 ID のまま（登録の検証がオプションから使うのは `user.id` だけ） |
| 主キー | A `users` の主キーは利用者名のまま、`id` を NOT NULL・UNIQUE で足す／B 主キーを `id` に変える | **A**（実装の判断。戻せる） | Q4 で決めたのは「ID を足す」こと（§7.11）。主キーを変えると、利用者名で引く今の処理（`findById`・パスワードの再設定）がすべて変わる。足すだけなら変更が小さい |
| 利用者を探す処理 | ID で探す `JpaUserDetailsService`（Bean。パスキーのログイン・パスワードの入れ直し）と、利用者名で探す `LoginNameUserDetailsService`（フォームのログインだけ）に分ける | — （実装の判断。戻せる） | 1つで両方を探すと、利用者名の欄に ID を入れてもログインできてしまう。フォームのログインの認証マネージャー（`AuthenticationManager`）には親を付けない（Bean の `UserDetailsService`＝ID で探す側に流れない） |

- テスト：`InternalUserIdTest`（ID は v4 の UUID で利用者ごとに違う・利用者名の欄に ID を入れてもログインさせない・利用者名を変えても `sub`（ID トークン・アクセストークン・userinfo）が変わらず同意の画面も出ない・移し替え＝消しすぎない行も）、`PasskeyVerificationTest`（登録のオプションの名前は利用者名で保存する名前は ID・利用者名を変えても登録済みのパスキーでログインできる）、`PasswordLoginAuthorizationTest`（`sub` は ID で利用者名ではない）、`LoginTest`（ログインした後の名前は ID）。`docs/rfc-conformance.md` に `sub-stable` の行を足した
- わざと破って確かめた（どれも上のテストが落ちる）：フォームのログインで ID でも探す／ログインした後の名前を利用者名に戻す／オプションの名前を利用者名にしない／移し替えでパスキーの利用者を書き換えない／利用者名で保存した同意を消さない／消す条件から「利用者名を指す」を外す／`client_credentials` の認可も消す／`id` を NOT NULL にしない
- PostgreSQL（2026-12-19・手元の PostgreSQL 16 で一度だけ。テストと CI は H2 の PostgreSQL 互換モード）：
  - v0.19 の形の DB（`id` の無い `users`・利用者名を指すパスキーの利用者・利用者名の認可と同意・`client_credentials` の認可）から起動 → ID を埋め、パスキーの利用者を ID に書き換え、利用者の認可・同意・捨てたリフレッシュトークンを消し、`client_credentials` の認可は残し、`id` を NOT NULL にした。2回目・3回目の起動は何もせず ID も変わらない。JPA の検証（`ddl-auto=validate`）も通り、ログインの画面が開く
  - 空の DB からも2回起動できる（`id` は NOT NULL・UNIQUE）
  - 気をつけること：起動のたびに `ALTER TABLE users ADD COLUMN IF NOT EXISTS` と `SET NOT NULL` が動く。DB のロールが表の持ち主であること。`SET NOT NULL` は表を読んでロックを取る（利用者が多くなったら、移し終えた後にこの2つを外す）
- ガイドの見直し（PR #23）：「起動のたびに動くデータの書き換え・削除は、残す行もテストで固定する」を `CLAUDE.md` に足すか → **足さない**（2026-12-19 利用者判断・案B。比べた案：A 今足す。まだ1回目なので、移し替えが2回目に出てきたら足す。それまでは reviewer の観点 `review/test-negative` で捕まえる）
- 既存の利用者名で `new User(...)` を作って save しない（DB の内部 ID は `updatable=false` で変わらないが、返り値は DB に無い ID を持つ）。既にいる利用者は読んでから変える（`UserConfig` のデモ利用者も）
- 既存のテストのうち `user("carol")` のようにログインしたことにするものは、名前がそのまま `sub` になる（DB の利用者を通らない）。本物のログインを通すテストで ID を確かめる
- 残り：
  - 利用者名を変える機能そのもの（今は DB を直接変えるだけ。`password_reset_token.username` も変える）
  - `user_credentials` → `user_entities` の外部キーと索引（パスキーの2表の整合。次の PR の候補）
  - アプリごとに違う `sub`（pairwise）。今は `public` だけ
  - （パスキーのログインで無効にした利用者を止めるのは v0.21＝§7.15 で入れた）
  - PostgreSQL での確かめを CI に入れる（今は手元で一度確かめただけ。下の「PostgreSQL」）

### 7.15 パスキーのログインでも無効な利用者を通さない（v0.21・2026-12-19）

§7.14 の PR の `harness-reviewer` が見つけた、前からの穴を直した（2026-12-19 利用者判断：次の PR で直す）。パスワードのログイン（`DaoAuthenticationProvider`）とパスワードの入れ直し（`ReauthenticateController`）は、無効にした利用者を通さない。パスキーのログインは、パスキーの検証だけで利用者の状態を見ていなかった。

- `PasskeyLoginAuthenticationProvider`：パスキーの検証（Spring の `WebAuthnAuthenticationProvider`）の後に、`AccountStatusUserDetailsChecker` で利用者の状態（無効・ロック・期限切れ）を確かめる。`SecurityConfig.sameSessionHandlingAsPasswordLogin` で、パスキーのログインのフィルタの認証マネージャーをこれにする
- 状態を見るのは検証の後（実装の判断・戻せる）。応答は検証に失敗したときと同じ 401 で、正しいパスキーを持たない人には、無効かどうかが分からない。検証は済んでいるので、署名カウンタは進む（正しい応答なので、次に同じ値を受け付けないほうが安全）
- テスト：`PasskeyVerificationTest#無効にした利用者は正しいパスキーでもログインさせない`（401・セッションにログインが残らない・応答の本文とヘッダーが壊れた署名のときと同じ・署名カウンタが進む）
- わざと破って確かめた：フィルタに認証マネージャーを渡さない／状態を確かめない／無効のときだけ応答にヘッダーを足す失敗ハンドラにする → どれもテストが落ちる
- 守ること（`CLAUDE.md`）に「無効にした利用者は、どのログインの方法でも通さない。ログインの方法を足したら、そのテストも足す」を足した
- 残り：止めるのは**新しいログイン**だけ。無効にする前にできたセッション・リフレッシュトークン・アクセストークンは失効させない（無効にする機能そのものがまだ無く、今は DB を直接変えるだけ）。無効にする機能を作るときに、その利用者の認可とセッションの失効を一緒に入れる

### 7.16 Spring Boot 3.5.16 と CVE-2026-47841 の見張り（v0.22・2026-12-19）

Spring Boot を 3.4.0 から 3.5.16 に上げた（Spring Security 6.4.1 → 6.5.11、Spring Authorization Server 1.4.0 → 1.5.8）。コードは変えずに全部のテストが通った。

CVE-2026-47841（[Spring のアドバイザリ](https://spring.io/security/cve-2026-47841)）は、次の3つが揃うと、端末を手にした人が UV（PIN・生体）を素通りしてパスキーでログインできるもの：パスキーを使う・UV を `REQUIRED` にする・セッションを分散ストア（Spring Session の Redis・JDBC 等）に置く。公開版で直っているのは 7.0.7 と 7.1.1 だけ（6.4.19・6.5.12 は有償サポートの版）で、7 系には Spring Boot 4 が要る。

- 判断（2026-12-19 利用者判断・案A）：

  | 案 | 中身 | 結果 |
  |---|---|---|
  | **A（採用）** | Boot 3.5.16 に上げ、CVE の前提を規約で見張る。Boot 4 へは次から小さく分けて移る | 3.5.16 はコードを変えずに全部のテストが通った。今は UV を必須にしておらず（§7.11 Q5）、セッションもメモリに置くので当たらない。その前提をテストで固定する |
  | B | この PR で Boot 4.1.4（Spring Security 7.1.4）に上げる | 試しに上げると本体の 9 ファイルがコンパイルで落ちた（パスキーのパッケージ・Jackson 3・Actuator のパッケージ）。パスキーの回避（§7.13・§7.15）も作り直しになる。差分が大きく、途中で判断が要りそう |
  | C | 何もしない（6.4.1 のまま） | 6.4.2 以降の直しが入らず、CVE の前提も見張られない |

- 規約 `deps/cve-2026-47841`（§3.1）：対象の版のあいだ、UV を必須にする書き方（`src/main/java`）と Spring Session（`pom.xml`・クラスパス）を落とす。版は実行時の `SpringSecurityCoreVersion` で見る。直った版に上げたら当たらなくなるので、そのときこの規約を外すかどうか決める
- カナリア（`CanaryRulesTest`）：推移的な依存（クラスパス）の分岐（対象の版でだけ当たる・pom で当たったら二重に数えない）、対象の版の境目（6.4.18／6.4.19・6.5.11／6.5.12・7.0.6／7.0.6.1／7.0.7・7.1.0／7.1.0.1／7.1.1、読めない版は対象とみなす）、UV を必須にする書き方（定数・static import・`*`）、当たらない書き方（`PREFERRED`・コメント・直った版）、Spring Session の当たる・当たらない
- わざと破って確かめた（`AuthRulesTest` が落ちる）：`UserVerificationRequirement.REQUIRED` を static import する／`pom.xml` に `spring-session-core` を足す。どちらも surefire の報告で `AuthRulesTest` が走って落ちたことを見た（§7.3）。推移的な依存の分岐は、pom で当たった後も数える形に変えると `CanaryRulesTest` が落ちる
- DPoP（RFC 9449）：Spring Authorization Server 1.5 から、メタデータに `dpop_signing_alg_values_supported` が出て、トークンの窓口が DPoP の証明を受け付ける（付いていればその鍵に結び付けたトークンを出す。切る設定は無い）。認可サーバの窓口とメタデータで上げる前と比べて変わったのはこれだけ（PAR の窓口は開かず、メタデータにも出ない）。判断（2026-12-19 利用者判断・案A）：

  | 案 | 中身 | 結果 |
  |---|---|---|
  | **A（採用）** | 証明を取り除いて Bearer で出し、メタデータからも外す（上げる前と同じ） | 方針（使わない。§7.5 の判断3＝JWT のまま寿命の短さで受ける、と同じ考え方でトークンを鍵に結び付けない）に合う。対応表の行は「方針：使わない」として「テスト」にし、振る舞いを固定する（決めたときは「対象外」のままの想定だったが、`docs/rfc-trace` が「確かめているなら『テスト』」と求めたので直した）。クライアントは `token_type` で DPoP が無いと分かる（RFC 9449 §5）。受け入れるかは、材料（テスト）をそろえて別に決める |
  | B | 受け入れて方針を変え、DPoP の振る舞い（結び付けたトークンを出す・不正な証明を断る）をテストにする | 方針を変える新しい判断になる。リフレッシュトークンの使い回しの検知・SPA・userinfo・introspection との組み合わせのテストが要る |
  | C | 今のまま、記録だけ直す | 外から使える振る舞いを誰も確かめていない状態が残る |

  - `IgnoreDPoPFilter`（認可サーバのチェーンの先頭）：`DPoP` ヘッダーと、同じ値を表す引数（`dpop_proof`・`dpop_method`・`dpop_target_uri`）を取り除く。引数で渡しても証明として読まれる（引数を残すとテストが落ちる）ので、ヘッダーと一緒に取り除く。`Authorization: DPoP …`（DPoP の方式）も取り除き、資格情報の無い要求として扱う：Spring Security 6.5 のリソースサーバ側（userinfo）は DPoP の方式に `WWW-Authenticate: DPoP …` で答える（DPoP を求める）ので、Bearer の 401 にそろえる（2周目のレビューで足したテストが見つけた）
  - `SecurityConfig`：2つのメタデータ（`/.well-known/openid-configuration`・`/.well-known/oauth-authorization-server`）から `dpop_signing_alg_values_supported` を外す
  - テスト：`RfcConformanceTest#メタデータにDPoPとPARを出さない`（PAR も出ないことを一緒に見る）・`#PARの窓口は開かずrequest_uriを出さない`・`#userinfoはDPoPの方式では答えない`（Spring Security 6.5 のリソースサーバ側。401 で、`WWW-Authenticate` に DPoP を出さない）・`#トークンの要求のDPoPヘッダーは無視してBearerで返す`・`#トークンの要求の引数のdpop_proofも無視してBearerで返す`（どちらも `token_type` が Bearer で、アクセストークンに `cnf` が無い）
  - わざと破って確かめた（surefire の報告で狙ったテストだけが落ちたのを見た）：フィルタを外す → ヘッダーと引数の2件／メタデータから外さない → メタデータの1件／引数を取り除かない → 引数の1件／DPoP の方式の `Authorization` を取り除かない → userinfo の1件。PAR の窓口は開く設定が無いので、わざと開いて確かめてはいない
- ガイドとセンサーの見直し（この PR の 3.5）：DPoP が増えたことは、どの計算系センサーも捕まえず、reviewer と手で叩いた比べで見つけた。ライブラリを上げると、メタデータの項目が黙って増える・減る。そこで `RfcConformanceTest#メタデータの項目は決めたものだけを出す` で、2つのメタデータの項目の集まりを固定した（増えても減っても落ちる。意図して変えるときは、リストと `docs/rfc-conformance.md` の行を一緒に直す）。メタデータから外さない変更で、このテストも落ちることを確かめた。窓口（パス）が黙って増えることは見ていない（次の Boot 4 で要るなら足す）
- 6.5.11 でも、§7.13 の「パスキーのログインに、フォームのログインと同じセッションの扱いとイベントの出し先を渡す」は要る（外すと `PasskeyVerificationTest` のセッション ID の付け替えと、ログイン直後の登録のテストが落ちる）
- 残り：
  - Spring Boot 4（Spring Security 7.0.7 / 7.1.1 以上）へ移る。動く単位に分ける（例：Jackson 3・Actuator のパッケージ → パスキー）
  - 見ていない経路：パスキーのオプションの保存先を自作する（`PublicKeyCredentialRequestOptionsRepository` 等）・Spring Session 以外の方法でセッションを共有する。今はどちらも使っていない
  - Spring Security 6.5 の JDBC 版のパスキーの保存（`JdbcUserCredentialRepository` 等）と Jackson の mixin に置き換えて、自作（`data/Jdbc*Repository`・`WebAuthnJacksonModule`）を減らすかを決める（`docs/SLO.md` の予定の続き）。それまでコードの「6.4 には無い」のコメントは残す
  - 手元のテスト用 RP（`test-rp/`）は Spring Boot 3.4.0 のまま（規約の外で、パスキーも使わないので CVE の前提に当たらない）
  - （登録の検証に失敗すると 500 になるのは 6.5.11 でも変わっていなかった。v0.24＝§7.18 で 400 にした）

### 7.17 パスキーを消せるのは本人だけ（v0.23・2026-12-19）

§7.11 の残り「パスキーを消す窓口（`DELETE /webauthn/register/{id}`）の認可を、このサーバ側でも確かめる層を足す」に取りかかって分かったこと：Spring Security 6.5.10 から、この窓口に認可の口（`WebAuthnRegistrationFilter#setDeleteCredentialAuthorizationManager`）が入った。窓口を単体で使うときの既定は「全部断る」だが、`http.webAuthn()`（`WebAuthnConfigurer`）は持ち主だけに許す `CredentialRecordOwnerAuthorizationManager` を自動で組み込む。§7.16 で 6.5.11 に上げたので、もう入っている。持ち主かどうかは、ログインした名前（内部 ID＝§7.14）で `user_entities` を引いて、パスキーの利用者と比べる。

- 判断（2026-12-19 利用者判断・案A）：

  | 案 | 中身 | 結果 |
  |---|---|---|
  | **A（採用）** | Spring の確かめに任せ、振る舞いをテストで固定する。自前の層は足さない | 同じ確かめを二重に持たない（YAGNI）。版を上げて崩れたらテストが落ちる。消してもアカウントの乗っ取りにはならず、もう一度登録するには再認証が要る（§7.13） |
  | B | A に加え、消す前にも再認証（直近5分。無ければパスワードの入れ直し）を求める | 盗まれたセッションでの削除も防げるが、Spring の既定の登録画面（`GET /webauthn/register`）の削除ボタンが5分を過ぎると 403 になり、画面の手当ても要る。後から足せる |
  | C | 何もしない | 守りが Spring の既定だけに頼り、テストで固定されない |

- テスト（`PasskeyVerificationTest`）：`本人は自分のパスキーを消せる`（204・消える）・`他人のパスキーは消せず無いIDと同じ403で答える`（他人の `user_entities` の行があることを確かめてから 403・残る。無い ID と同じ応答（状態・本文・Content-Type・ヘッダーの名前）で、他人のパスキーがあるかどうかが分からない）・`ログインしていなければ消せない`（403・残る）・`CSRFトークンが無ければ本人でも消せない`（403・残る）
- わざと破って確かめた（surefire の報告で狙ったテストが落ちたのを見た）：消す窓口の認可を「誰でも許す」にする → 他人と未ログインの2件／「全部断る」にする → 本人の1件／「ログインしていれば許す」にする → 他人の1件／「パスキーの利用者があれば許す（持ち主と比べない）」にする → 他人の1件（持ち主と比べる確かめを通っていることを示す）
- 残り：
  - 消す前の再認証（上の案B）。盗まれたセッションへの守りが要るようになったら足す
  - 消したことを利用者に知らせる（メールの仕組みを作るとき。Q1 の登録の通知と一緒）
  - Spring の既定の登録画面（`GET /webauthn/register`。パスキーの一覧と消すボタン）を、自前の `index.html` とは別に出している。出し続けるか、見せるもの（未ログインのときの見え方を含む）をテストで固定するかは、消す UI か案B を考えるときに決める

### 7.18 パスキーの登録の検証で落とした応答は 400（v0.24・2026-12-19）

§7.11 の残り「登録の検証に失敗すると 500」を 6.5.11 で確かめた：変わっていなかった。`WebAuthnRegistrationFilter` は、本文が JSON として読めないときとオプションがセッションに無いときは 400 を返すが、検証（`registerCredential`）の例外は捕まえずに投げる。type・origin・challenge・RP ID の違い・UP なし・期限切れ（自前の確かめ）・読めない attestationObject のどれも、本物のサーバでは 500 になっていた。利用者の誤りや攻撃の試みが、サーバの故障（5xx）に見える。

- 判断（2026-12-19・戻せる判断として進めた。利用者は「推奨どおり」）：

  | 案 | 中身 | 結果 |
  |---|---|---|
  | **A（採用）** | `PasskeyRelyingPartyOperations` が検証の失敗（webauthn4j の `VerificationException`・`DataConversionException` と期限切れ）だけを `PasskeyRegistrationRejectedException` に包み、`PasskeyRegistrationRejectedFilter`（`POST /webauthn/register` だけ）がその型だけを 400 にする | 何を「利用者の誤り」とするかを1か所で決められる。保存の失敗などほかの例外は 500 のまま（故障を隠さない） |
  | B | `POST /webauthn/register` で出た例外をすべて 400 にする | 作るのは小さいが、DB の故障なども利用者の誤り（4xx）に隠れ、故障に気づけなくなる（登録の窓口は SLI の CUJ の外＝`SliMetricsFilter` では数えていない） |
  | C | 何もしない（500 のまま） | 作らなくてよいが、5xx に利用者の誤りが混ざる。Spring が直すのを待つ |

- 応答：400・`application/json`・本文 `{"success":false}`（Spring の成功の応答 `{"success":true}` と同じ形）。どの検査で落ちたかは返さない（攻撃の試みに手がかりを渡さない）。理由はサーバのログ（INFO）にだけ出す。`index.html` と Spring の既定の登録画面は、どちらも `response.ok` だけを見るので、画面の手当ては要らない
- 検証より前の断り（harness-reviewer 1周目の Y1・Y2 で見つけ、この版で直した。どちらも本物の要求で 500 になるのを確かめた）：
  - 登録済みの credentialId：Spring は検証の前に `IllegalArgumentException` で断る（500）。ほかの失敗だけ 400 にすると、登録済みかどうかが応答の違いで分かる。そこで `PasskeyRelyingPartyOperations` が先に保存先を引き、同じ 400・同じ本文で断る（問い合わせが1回増える。Spring 側でも同じ確かめが残る）
  - 検証に要る項目（`rawId`・`attestationObject`・`clientDataJSON`）が欠けた本文：Spring の中で NPE（500）になる。先に有無を見て断る
  - `IllegalArgumentException` をまとめて包む案は採らない（Spring の `Assert` 由来のサーバ側の誤りまで 400 に隠す）
- 認証（ログイン）の失敗は前から 401（`WebAuthnAuthenticationFilter` が認証の失敗として扱う）。この版では変えていない。自前の期限切れの確かめも、認証の側は今までどおり `IllegalArgumentException` を投げる
- センサーの穴：`PasskeyVerificationTest` の要求を送るヘルパーが例外を捕まえて「登録しなかった」に読み替えていたため、500 になることがテストに見えなかった。ヘルパーは状態コードを返すようにし、断る7件は 400 を、通す件は 200 を確かめる（§7.3 にも書いた）
- テスト：`PasskeyVerificationTest`（断る7件が 400 で保存しない・`検証で落とした登録は400と成否だけを返し理由を書かない`・`読めないattestationObjectの応答も400で断り登録しない`・`登録済みのcredentialIdの応答は400で断り上書きしない`・`欠けた項目のある応答は400で断り登録しない`）、`PasskeyRelyingPartyOperationsTest`（検証の例外は原因を付けて包む／サーバ側の例外は包まずそのまま投げる／期限を過ぎた登録は検証に回さない）、`PasskeyRegistrationRejectedFilterTest`（登録の窓口で検証に落ちたら 400／登録の窓口でもほかの例外はそのまま投げる／登録の窓口でなければ検証の例外も変えない）
- わざと破って確かめた（surefire の報告で狙ったテストが落ちたのを見た。3つのテストのクラスをまとめて流した件数）：包まずにそのまま投げる → 9件／期限切れを `IllegalArgumentException` に戻す → 2件／フィルタを外す → 11件／フィルタがすべての例外を捕まえる → ほかの例外の1件／すべての窓口で捕まえる → 窓口でない1件／本文に理由を書く → 本文の2件／状態を 500 にする → 12件／`DataConversionException` を包まない → 読めない attestationObject の1件／包む例外を `RuntimeException` に広げる → サーバ側の例外の1件（Y3。要求のテストでは捕まらず、単体のテストだけが捕まえる）／登録済みの確かめを外す → 1件／欠けた項目の確かめを外す → 1件
- `harness-reviewer`（1周目）：🔴0件・🟡6件。Y1（登録済みの credentialId が 500 で、応答の違いから登録済みかが分かる）・Y2（欠けた本文が 500）・Y3（包む範囲を広げても落ちるテストが無い・件数の数え違い）・Y4（古い Javadoc の消し忘れ）・Y5（登録の窓口は SLI で数えていないのに「SLO の 5xx」と書いた）・Y6（対応表に方針とテストが無い）を、すべてこの版で直した
- ガイドとセンサーの見直し（この PR の 3.5）：
  - 500 が見えなかったのは、テストの道具が例外を握っていたため。§7.3 と `CLAUDE.md` に「道具で例外を読み替えず、状態コードで確かめる」を足した。字面の規約（テストのコードの `catch` を落とす）は、例外を包み直すだけの正しい `catch` と見分けにくいので入れない（同じ形を見つけたら規約を考える）。今、テストのコードで握っているところは無い
  - 登録済みの ID で応答が分かれること（Y1）は reviewer だけが捕まえた。`review/auth-enumeration` の観点に「失敗の一部だけ応答を変えたとき、残りの失敗との違い」を足した（`.claude/agents/harness-reviewer.md`・§3.2）
- 残り：
  - Spring Security 7 に移るとき、登録のフィルタが検証の例外を自分で 400 にするようになっていれば、このフィルタは外せる（外しても上のテストが通るかで確かめる）

### 7.19 実ブラウザでの通しを CI に（v0.25・2026-12-26）

利用者判断（2026-12-26）。判断と中身は `docs/test-rp.md` §6。

- センサー：CI の `build` ジョブに段 `e2e` を足した。認可サーバ（`scripts/run-local.sh`＝`dev`・H2）と2つのテスト用 RP を起動し、Chromium でパスワードのログインからログアウトまでを通す（Playwright。2件・20秒ほど）。`/pre-pr` の §1 でも流す
- なぜ要るか：パスワードの利用者がトークンを受け取れない不具合（`docs/test-rp.md` §3）は、Spring のテストでは見つからず、実ブラウザで通して初めて見つかった。つなぎ目（認可の保存・CORS・同意・ログアウト）は、窓口ごとのテストでは片側しか見えない
- わざと破って確かめた：§3 の不具合を戻す／既定のチェーンの CORS を外す／SPA のトークンを sessionStorage に置く／テスト用 RP のログアウトを認可サーバに知らせない／SPA のクライアントの同意を求めない／SPA で `console.error` を出す → どれも `e2e` が落ちる（`test-rp.md` §6）
- ガイドとセンサーの見直し（この PR の 3.5）：
  - 1つ目の破り方は、最初に違うクラス（ID で探す `JpaUserDetailsService`。パスワードのログインは名前で探す `LoginNameUserDetailsService` を使う）を壊して、通しが通ってしまった。テストの穴ではなく破り方の誤りだったが、「わざと破るときは、その流れが実際に通るクラスを壊す」は §7.3 の破り方の注意と同じ。足すガイドは無い
  - Stop フックは `e2e/` を見張らない（起動に20秒かかり、ターンごとには重い）。通しは `/pre-pr` と CI に任せる
  - reviewer は「テストのクラスパスで起動すると、テストの `@TestConfiguration` が通しの認可サーバに混ざる」と指摘した（Y1）。動かして確かめると、足されるのはテストの依存だけで、テストのクラスは入らなかった（`test-rp.md` §6）。コードを読むだけの指摘は、起動して確かめられるものは確かめてから直す。これを `/pre-pr` の §2 に1行足した（2周目の指摘 Y2 案A）
- 残り：
  - ~~パスキーの通し（Chromium の仮想の認証器）~~ → v0.26 で入れた（§7.20）。登録の前の再認証（§7.13）の通しはまだ
  - PostgreSQL での通し（今は H2。本番の DB との違いは見ない）

### 7.20 パスキーの通し（v0.26・2026-12-26）

利用者判断（2026-12-26）。判断と中身は `docs/test-rp.md` §6.1。

- センサー：通しの段 `e2e` に、パスキーの登録とパスキーでのログイン（Chromium の仮想の認証器）を足した。RP から来てパスキーでログインすると RP に戻り、`acr`・`amr` がパスキーを表すことを見る
- **見つけた不具合**：パスキーでログインすると、RP に戻らず認可サーバのトップで止まっていた（ログインの画面の JavaScript が、応答の戻り先を使わずに `/` へ進んでいた）。直した。戻り先が認可サーバの外を指していたら使わない
- ガイドとセンサーの見直し（この PR の 3.5）：
  - 見えていなかった理由：パスキーの Spring のテスト（§7.8・§7.11）は、ログインした状態を画面の JavaScript を通さずに作る。画面の JavaScript（`templates/*.html` の中のスクリプト）を確かめるものは、この通しまで何も無かった。画面の JavaScript を変える差分は、通しを足すか直すかを考える。reviewer の観点 `review/test-mutation` の対象に「画面の JavaScript」を足した（`.claude/agents/harness-reviewer.md`）
- 残り：
  - 登録の前の入れ直し（§7.13）の通し（`docs/test-rp.md` §4）
  - SPA（公開クライアント）からのパスキーのログイン。サーバー側の RP と同じ画面を通るので、今は入れない

### 7.21 週次レポートの最初の分析（v0.27・2026-12-26）

利用者判断（2026-12-26）：§8.5 の「改善の提案」を、たまった3週分（W49〜W51）と10月からの記録（reviewer の指摘137件）で1回、手で行う。比べた案：W52 を待つ（数字が増えてから判断できるが、分かっている改善が先送りになる）。

**数字**：W51 の漏れの表では、指摘の 93%（42件中39件）が reviewer の段で初めて捕まっていた（計算系の段は 5%）。reviewer の指摘137件の観点の内訳は `review/other` 38・`review/docs-sync` 28・`review/rfc-conformance` 19・`review/test-mutation` 16・`review/test-negative` 13・ほか。

**再生（提案する確かめを、指摘が出たときのコミットにかけて、捕まえられたかを見る）**：

| 候補 | 再生の結果 | 決定 |
|---|---|---|
| CI の段の名前が docs の段の一覧にある | PR #18 の 1953f0c で `rp` が無いことを捕まえた（reviewer の指摘と同じ） | 規約 `docs/ci-steps` にした |
| CLAUDE.md の docs の版が本文の版と同じ | PR #4 の 79017d4 で harness.md の版の食い違い（v0.3 と v0.4）を捕まえた。PR #22・#23 の指摘（版の要約の**中身**）は捕まえない | 規約 `docs/version-sync` にした。中身は `/pre-pr` §3 の確かめに足した |
| 設定の環境変数が `.env.example`・README にある | PR #16・#17 のどのコミットでも0件。指摘（🔴4件）は名前の有無ではなく、説明の中身（起動が止まる条件・変えたときの影響）だった | 規約にしない。`/pre-pr` §3 の確かめに足した |
| 変異テスト（PIT 1.31.1・pitest-junit5-plugin 1.2.3）で「壊してもテストが落ちない」を見つける（`review/test-mutation`・`review/test-negative` の29件。原因は v0.28 で分かった＝§7.22） | PR #16 の be8da6a で、reviewer が見つけた「`requireValidIssuer` の呼び出しを消しても落ちない」を、PIT の結果と、手で壊した結果が**食い違った**。PIT：変異「removed call to `requireValidIssuer`」（206行目）を KILLED とし、落としたテストを `AuthorizationCodeFlowTest#code_verifierが無ければ交換しない` とした（`AuthorizationServerConfig` の変異45件はすべて KILLED）。手：同じ1行を消して `./mvnw test` を流すと、186件すべて通った。原因は分かっていない（候補：Spring のテストの文脈の使い回しと PIT の組み合わせ・PIT がテストの基盤の失敗を KILLED に数えた・手で試した条件の違い）。1回に1分以上かかる（2クラスで75秒） | 今は入れない。原因を時間を区切って調べる（次の作業。利用者判断の順番） |

docs のずれ（28件）のうち、字面で捕まえられたのは2件だけ。残りは説明の中身の誤り・不足で、reviewer の段で捕まえるのが合っている。93% という数字は、すぐには大きく下がらない見込み。

**`review/other`（38件）を分けた**：何の観点にも当たらなかった指摘の中で、まとまった2つを観点にした。`review/db-portability`（H2 と PostgreSQL の違い。PR #11・#23 の3件）と `review/harness-input`（ハーネスに外から入る値の扱い。PR #12・#21 の5件）。次の週次レポートから、§5 の誤検知の表でこの2つが別に数えられる。

- わざと破って確かめた：CLAUDE.md の harness.md の版を v0.25 に戻す／§2 の段の一覧から `e2e` を消す → `DocsSyncRulesTest` が落ちる。規約の側を次のように壊す → 見本のテストが落ちる：名前を `` `名前` `` でなく地の文でも通す／版を先頭の数行でなく全文から読む／同じ docs を指す最初の行で抜ける／`＝` の無い vN.M も要約とみなす／最後の要約を取る／§2 の外の行も段の一覧とみなす／`--steps` を1か所だけ見る
- reviewer の2周目（🟡3）で直したこと：要約を見つけた行の下限（`MIN_SUMMARIES`）と、後ろの別の docs の要約を拾わないこと／センサーの列挙（Stop フック・CI のコメント）と説明の取り残し／§2 を見出し `## 2.` で見分けることを違反メッセージと §3.1 に書いた
- reviewer の1周目（🔴1・🟡5）で直したこと：違反メッセージの根拠をたどれる節にした／版の要約を `vN.M＝` の形だけにし、直し方を「どちらが正しいかを確かめて合わせる」にした（節の版の注記を今の版に書き換えさせない）／段の一覧を §2 の中だけで探し、`--steps` を全部見る／PIT の記録を事実の形にした／センサーの列挙に `DocsSyncRulesTest` を足した
- 残り：
  - ~~変異テストの原因の調べ（上）~~ → v0.28 で分かった（§7.22）
  - 定期の分析（§8.5）。手で数回回してから形を決める
  - W52 以降のレポートで、`/pre-pr` §3 に足した2つの確かめの後に `review/docs-sync` の🔴が減ったかを見る

### 7.22 変異のカナリア（v0.28・2026-12-26）

**PIT の食い違いの原因**（§7.21 の続き。利用者判断の順番で調べた）：PIT は、変異を作る前にふだんのテストを1回流して「どのテストがどの行を通ったか」を記録し、変異ごとに**その行を通ったテストだけ**を流す。Spring のテストは起動したアプリの状態（文脈）を後のテストで使い回すので、設定を読む行（`@Bean` のメソッドの中など）を通るのは、**文脈ごとに最初の1件**のテストだけになる。be8da6a で確かめた：

| 確かめたこと | PIT | 手で壊して `./mvnw test` |
|---|---|---|
| `requireValidIssuer` の呼び出しを消す（対象を `AuthorizationServerConfig` の45件全部にして流す） | KILLED（§7.21） | 186件すべて通る |
| 同じ変異。対象をこの変異のある `authorizationServerSettings` だけに絞る | SURVIVED | 186件すべて通る |
| 同じ変異。`-DfullMutationMatrix=true`（その行を通ったテストを全部流す） | SURVIVED。流したのは5件だけ（`AuthorizationCodeFlowTest` の21件のうち1件） | — |
| 同じメソッドの `return` を `null` にする（対象を絞る） | SURVIVED（5件だけ流した） | 80件がエラー |

- SURVIVED の向き（PIT では通るのに、手で壊すと落ちる）は、上の仕組みで説明がつく（`fullMutationMatrix` で5件しか流さないことを見た）
- KILLED の向き（45件全部で流したときの KILLED）は、同じ JVM で前に流した別の変異の影響とみているが、**確かめていない**（分かっているのは、対象を絞ると SURVIVED に変わることだけ）
- 結論：今のテストの作り（Spring の文脈を使い回す）のままでは、Spring の設定のコードへの PIT の判定は当てにならない（PIT はテンプレートの JavaScript は変異させない）

**決定**（2026-12-26 利用者判断＝案A）：壊し方とそれを捕まえるテストを一覧（`.claude/hooks/mutations.json`）に残し、週1回スクリプト（`.claude/hooks/mutation_canaries.py`）で1件ずつ壊して、決めたテストを本当に流す。比べた案：B PIT を Spring を使わない小さなテストの対象だけに使う（自動で広く拾えるが、「壊しても落ちない」の指摘の多くは Spring の設定・画面にあった）／C 何も入れず原因だけ残す（手間は無いが、reviewer と手での確かめ頼みのまま）。

- 一覧の1件：`id`・`file`・`find`（壊す1か所。ちょうど1回あること）・`replace`（壊した形）・`runner`（`maven`・`spa`・`e2e`）・`tests`（捕まえるテスト）・`why`（何の守りか）・`from`（どこで見つけた形か）
- 判定：maven は surefire の報告に失敗・エラーがあれば killed、すべて通れば survived、コンパイルが通らない・テストが流れない・時間切れ（1回5分）なら invalid。spa・e2e は終了コードで分ける（JavaScript の書き間違いでも、同じファイルの別のテストの揺らぎでも「落ちた」になるので、壊し方は動く形で書く。テストの指定は空白区切りで、ファイルの実在を `check` が見る＝指定の誤りで「テストが無いまま落ちて killed に見える」を防ぐ）。壊す前に一度流して通ること（基準）を確かめ、落ちたら止める
- 終了コード：すべて killed なら 0、survived・invalid が1件でもあれば 1（週1回のワークフローが赤になる）、基準の失敗・一覧の誤り・`--only` の知らない id・壊したまま残っているなら 2
- 壊したまま残さない（どれもフックのテストで見ている）：
  - テストが落ちても、例外・Ctrl-C でも finally で、SIGTERM・SIGHUP は例外に変えて、元に戻す
  - 壊す・戻す書き込みの間はシグナルを待たせ、書き込みは一時ファイルから置き換える（途中で止まっても、ファイルは元か壊した形のどちらか。権限・改行は変えない）
  - 壊す前に元の中身を `.git/harness-mutation-in-progress.json` に書く（git が使えなければ `target/harness/`＝`mvn clean` で消える）。戻せずに止まったとき（SIGKILL 等）は、次の `check`・`run` が、ファイルがまだ壊した形なら戻し、その後に変わっていれば戻さずに止まって知らせる（exit 2）
  - 同時に2つ流さない：ロック `.git/harness-mutation-lock`（pid）。持ち主が生きていれば、後から来た `check`・`run` は何もせず exit 2（相手の壊した形を戻さない）。持ち主がいなければ取り直す
  - 時間切れ・中断のときは、テストのプロセスをグループごと止める（e2e の webServer が固定のポートに残ると、次の件が「ポートが使われている」で落ちて偽の killed になる）。送るのは SIGINT → SIGTERM → SIGKILL の順。playwright は SIGINT で自分の webServer を止めるが、SIGTERM では止めずに終わる（webServer は別のプロセスグループにいるので、こちらからは届かない）。手元で、e2e の件の途中で SIGTERM を送り、ポート（8080・9000・9100・18081）が空くことを確かめた（SIGTERM から送ったときは 8080・18081 が残った）。フックのテストは、孫まで止まることと SIGKILL まで進むことを見る（SIGINT が要ることは本物の e2e でしか見えないので、テストには無い）。結果は1件ごとに `target/harness/mutations.json` に書く
- 最初の12件：PR #16・#22・#23 で reviewer が「壊しても落ちない」と指摘した形（issuer の確かめ3件・確かめ直しで止めた利用者を通さない・移し替えでクライアントの認可を残す）、PR #28・#29 で手で壊して確かめた形（CORS の事前確認・パスキーの amr・ログイン後に戻る先の確かめ2件・SPA のトークンをメモリに置く）、規約の守り（再設定トークンを一回限り・リフレッシュトークンの使い回しで失効）。maven の9件は、全テストを流して落ちたテストのクラスを `tests` にした（どれも1クラスだけが捕まえていた）
- 手元で12件を流して、すべて killed（基準を含めて約3分。決めたテストだけを流すので、1件10〜25秒）
- わざと破って確かめた：
  - 捕まえないテストを指す（`requireValidIssuer` の呼び出しを消して `AuthorizationCodeFlowTest` だけを流す）→ survived・exit 1。コンパイルが通らない壊し方 → invalid
  - スクリプトの側を壊す → フックのテストが落ちる：例外のときにファイルを戻さない／`find` が2回あっても通す／結果を取り違える／基準の失敗を見ない／コンパイルの失敗を見分けない
- 限界：一覧に無い所は見ない（PIT のように自動では作らない）。Stop フックは見ない（`src/` を変えて `find` が消えると、`/pre-pr` と CI のフックのテストで気づく）。結果は週次レポートにはまだ入れていない（`harness_collect.py` が読むのは `ci.yml` の実行だけ。落ちればこのワークフローが赤になる。レポートに入れるかは、何週か回してから決める）
- reviewer の1周目（🟡6）で直したこと：壊したまま残さない仕組み（印・SIGTERM・時間切れ・改行）／spa・e2e のテストの指定の誤りを `check` で捕まえる／終了コードと `--only` にテストを足し、知らない id を誤りにした／PIT の記録の、確かめた所と確かめていない所を分けた／CLAUDE.md の「毎回見る」が Stop フックを含まないことを書いた／`from` をリポジトリの中でたどれる形にした
- reviewer の2周目（🟡4）で直したこと：同時実行のロック／書き込みを置き換えにし、壊す・戻す間はシグナルを待たせる／時間切れ・中断でプロセスをグループごと止め、結果を1件ごとに書く／SIGHUP・Ctrl-C のテストと、`check` が戻すことの説明

### 7.12 チャットでの利用者の指摘を記録する口（v0.18・2026-12-19）

利用者判断（2026-12-19・案A）。このリポジトリでは、仕様や判断をチャットで話して決めることが多い。§7.11 の Q5（決めていない仕様＝UV 必須を入れていた）はチャットで利用者が見つけたが、記録の4つの出どころ（Stop・pre-pr・reviewer・CI）のどれにも当たらず、週次のレポートの数字に出なかった。

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| チャットでの指摘をループに入れるか | A 出どころ `human` の口を足し、指摘を受けたらその場で Claude が1行の要約を記録して PR の隠しブロックに入れる／B 指摘は PR のレビューコメントで書いてもらい、§8.5 のコメントの収集を作る／C 今のまま（docs の文章だけ） | **A** | 今の形（JSONL・隠しブロック・週次の収集）をそのまま使え、作る量が小さい。漏れの表で「センサーでは捕まらず、人が見つけたもの」が数えられる。B は §8.5 の予定どおり後から足せる（出どころは同じ `human`） |
| 収集で PR の説明の `human` を受け付けるか | A すべての PR から受け付ける／B このリポジトリのブランチから出た PR からだけ受け付ける（fork の PR は捨てる）／C 今のまま捨てる | **B**（2026-12-19 利用者判断・PR #21。戻せる） | v0.10 では、人の指摘は §8.5 の API の収集（PR のレビューコメント）で集める見込みで、PR 説明の `human` は**わざと捨てていた**（§8.4 の変異「PR 説明の human も受け付ける」で確かめていた）。v0.18 はその判断を上書きせず、新しい判断として足す：チャットでの指摘は API では取れず、記録を書けるのは PR を作る側（Claude）だけなので、隠しブロックで運ぶ。ただし人の指摘を外から書き足させないよう、受け付ける範囲は一番狭くし、CI のアーティファクトで fork の分を捨てるのと同じく、元のブランチがこのリポジトリにある PR だけにする。CI のアーティファクトからの `human` は今までどおり捨てる |
| ルールID | 既存のルール・観点に当たればそれ、当たらなければ `gap/<短い名前>` | — | §2 の事象の形の決まり（センサーの穴）に合わせる |

- 使い方：`python3 .claude/hooks/harness_events.py human --rule <ID> --note <1行の要約> [--file <パス>] [--severity red|yellow|info]`。id はブランチごとに H1, H2…。`pr-block --outcome H1=fixed` で扱いを渡す（指定が無ければ open）
- ★public：利用者の言葉を写さない。何が起きたかを、ファイル・ルールID・1行の要約にする（§1）。要約は300字・1行まで（形の違う値は書かずに失敗する）
- 記録するもの：利用者が見つけた不具合・取り違え・決めていない仕様・ガイドの穴。記録しないもの：やり方の指示（「毎回〜して」）そのもの＝ガイドを直す方で受ける。決めてもらった判断＝docs の判断表に残す
- 作業ブランチが無いとき・PR のマージ後に指摘されたとき：次の作業ブランチを作ってから記録し、要約に元の PR 番号（`#NN`）を書く（1件目の H1 と同じ扱い。漏れの表では記録を付けた PR の1件として数える）
- reviewer の指摘と同じものを利用者も指摘したとき：同じルールID と `--file` で記録する（漏れの表は PR・ルール・場所で1件にし、前の段＝reviewer に数える）。`--file` はリポジトリ内の相対パスだけ（絶対パス・`~`・`..`・制御文字は失敗にする）
- 1件目：§7.11 Q5（`gap/unbacked-spec`。PR #20 で直した。記録はこの口を入れた PR に付けた＝漏れの表ではこの PR の1件として数える）
- テスト：`test_harness_events.py`（H1… の数え方＝human 以外の行は数えない・形の違う値で失敗＝制御文字・値の書き忘れ・外のパス・pr-block の outcome）、`test_harness_collect.py`（隠しブロックの `human` を受け付ける・fork の PR の `human` は捨てる・漏れの表で human の段に数える・reviewer と同じルールと場所なら reviewer の段で1件）
- わざと破って確かめた：`PR_BLOCK_SOURCES` から `human` を外す → 隠しブロックのテストが落ちる。fork の PR の確かめを外す → fork のテストが落ちる。要約の制御文字の確認を改行だけに戻す・`--file` の確かめを外す・`--` で始まる値を値として取る → どれも形のテストが落ちる
- `harness-reviewer`（1周目）：🔴1件（v0.10 でわざと外していたのを「記録は無い」と書いていた＝§8.4 を見落とした。上の判断の理由を直し、§8.1・§8.2・docstring の出どころの一覧に human を足した）と🟡4件（fork の PR からの `human`・ブランチが無いときの記録のしかた・`--file` と要約の形・テストの穴）を直した。見落としは `grep` の結果を行の途中で切って読んだため。`/pre-pr` の 3.5 に「前の判断を変えたなら、その記録を全文で確かめる」を足した

### 7.23 クラウドに置く設定の見張り（v0.29・2026-12-28）

認可サーバと SPA を Render に置く PR（`docs/deploy.md`）の reviewer（1周目）の指摘 Y2・Y5 の案A。クラウドでだけ壊れる所を、CI と週1回の変異のカナリアで見張る。

- 規約 `db/rls-all-tables`（§3）：reviewer 2周目の指摘 Y1 の案A。表の RLS（`docs/deploy.md` §4 の2枚目の壁）を字面で見る。Testcontainers で本物の PostgreSQL を立てる案Bは、CI と `/pre-pr` に Docker が要るので採らなかった
- 規約 `config/render-env`（§3）：`render.yaml` に秘密の値を書かない／`FORWARD_HEADERS_STRATEGY` を `native` にする。`CloudSettingsTest` は設定を自分で渡すので、`render.yaml` の `native` を消しても落ちない（だから規約にした）
- 変異のカナリア（§7.22）に6件：platform の行を消す（`db/rls-all-tables` が捕まえる）・SPA の origin の起動時の確かめを消す・http の localhost を通す・CORS が設定を見ない（2つのチェーンそれぞれ）・SPA の戻り先が設定を見ない。1つ目のチェーン（実際の GET に答える）の CORS は事前確認のテストでは捕まらなかったので、`CloudSettingsTest` に実際の GET のテストを足した
- わざと破って確かめた：`render.yaml` の `native` を `none` にする／`DB_PASSWORD` を `value:` で書く → `DocsSyncRulesTest` が落ちる
- 見張らないもの：`schema-postgresql.sql`（RLS）が PostgreSQL で通るか（テストの H2 では流れない）。手元の PostgreSQL で確かめ、置いた後に Supabase でも確かめる（`docs/deploy.md` §4・§6）。`Dockerfile` も CI では作らない（`docs/deploy.md` §7）

### 7.24 鍵のエラーのメッセージに値を出さない（v0.30・2026-12-29）

初めて Render に置いたとき、形の崩れた署名鍵で起動が止まり、メッセージ（`no PEM block of type PRIVATE KEY found`）からは何が違うか分からなかった（`docs/deploy.md` §8）。そこで、何が違うか（BEGIN・END の行が無い／崩れた・ASCII でない文字・base64 でない文字・種類違いの鍵）を添えるようにした。メッセージは起動のログ（Render の画面）に出るので、値は1文字も出さない。

- テスト（`SigningKeysTest`）：崩れ方ごとのヒントと、メッセージに base64 の16文字以上の並びが無いこと（reviewer の指摘 Y1 の案A。本体の1行と比べるだけだと、1行より短い漏れを見逃す）
- 変異のカナリア（§7.22）に2件：形が崩れた鍵のメッセージに値の一部（30文字）を足す（reviewer 1周目の指摘 Y2 の案A。強める前のテストでは生き残る形）／種類違いの鍵のメッセージに PEM の本体を足す（2周目の指摘 Y1 の案A。テストのダミーの本体はしきい値より長くした）。`run --only` で2件とも捕まった
- 添えた変換のコマンド（`openssl pkcs8 -topk8 -nocrypt`・`openssl pkcs8 -in`）は、OpenSSL 3.0 で流して `BEGIN PRIVATE KEY` になることを確かめた
- reviewer の指摘 R1：「行が欠けた」か「崩れた」かを裸の `BEGIN`・`END` で見分けると、base64 の本体に偶然ある `END` に当たる（鍵を毎回作るテストが約 0.6% で落ちる）。型名まで含めて見るようにし、本体に `END` を含む固定の値のテストを足した。裸の `END` に戻すと落ちることを確かめた

### 7.25 DB の接続の `verify-full`（v0.31・2026-12-29）

誰でも登録できる画面（パスワードを預かる）の前に、DB への通信の相手を確かめる形にした（`docs/deploy.md` §4・§9）。

- 起動のときの確かめ `DatabaseTls`（`DatabaseTlsTest`）：PostgreSQL の URL が手元でなければ `sslmode=verify-full` でないと、DataSource を作った直後（DB につなぐ前）に止める。見るのは環境の値でなく、bind が済んだ DataSource の実物（URL とドライバに渡る properties。reviewer 1周目の指摘 Y1 の案A＝`hikari.jdbc-url`・`data-source-properties` の抜け道を塞いだ）。`sslfactory` は決めた2つだけ通し、`sslhostnameverifier` は止める。Spring に組み込まれて SQL の初期化より前に効くことを `ApplicationContextRunner` で確かめる（指摘 Y2 の案A）。URL はドライバ自身の解析（`Driver.parseURL`）で読み、名前の大小・2度書き・エンコードの扱いをドライバとずらさない（そのため PostgreSQL のドライバを `compile` にした）
- 規約 `db/ca-in-image`（§3）：`Dockerfile` は CI で作らないので、CA を足す行を字面で見る。CA の期限も見る（期限の 180 日前から当たる＝差し替えの準備を始める合図）
- 変異のカナリア（§7.22）に6件：`verify-full` を見ない・確かめが DataSource に効かない・決めた以外の `sslfactory` を通す・`Dockerfile` の CA を足す行を消す・確かめの Bean を登録しない・環境の URL だけを見る。`run --only` で6件とも捕まった。2周目で2件を足した（`sslhostnameverifier` を通す・規約が CA でない証明書を通す）。全部で8件
- 動くもので確かめた：TLS を有効にした PostgreSQL 17 と自前の CA で、`Dockerfile` の動かす像と同じ行の像を4通り動かした（`docs/deploy.md` §4）。Supabase の pooler には手元から届かないので、置いた後の起動で確かめる（`docs/deploy.md` §9）
- 規約の見本（指摘 Y6 の案A）：CA でない証明書（見本が「読める・CA でない」ことをテストの中で先に確かめる。2周目の指摘 R1：見本の改行がずれて「読めない」の枝で当たり、緑のまま CA でない枝を見ていなかった）・読めないファイル・`keytool` が `COPY` より前・`-file` が `COPY` の行き先と違う
- 置く手順（指摘 Y3 の案A）：切り替えの前に PC から pooler の証明書を確かめる方法と、止まったときの戻し方を `docs/deploy.md` §9 に書いた。CA を JVM 全体で信頼する判断は `docs/deploy.md` §1 に（指摘 Y4 の案A）
- 2026-12-29 の切り替えの後（`docs/deploy.md` §9.1）：sslmode の書き違いを添えるメッセージと、そのカナリア2件（ヒントを消す `db-tls-explains-sslmode-typos`・ヒントに URL の後ろを足す `db-tls-typo-hint-hides-url`）を足した。§7.25 のカナリアは全部で10件
- 見張らないもの：Supabase がどの CA で署名しているか（Supabase が替えたら、置いた後の起動で止まる。起動での失敗なら Render は前の版を動かし続ける＝`docs/deploy.md` §9.1 で確かめた。build の失敗では確かめていない）

### 7.26 誰でも登録できる画面の守り（v0.32・2026-12-29）

スマホから試せるように、誰でも利用者を作れる画面を足した（`docs/deploy.md` §10。判断は §1）。パスワードを預かる入口が外に開くので、守りの行ごとにテストとカナリアを置いた。

- 追加は INSERT だけ（`SignupService`）：書く前のコードを読んで見つけた。利用者の保存はどこも JPA の `save` で、主キー（利用者名）が既にあると上書き（merge）になる。登録の画面で `save` を使うと、既にいる利用者のパスワードを他人が書き換えられる。確かめ（`existsById`）と INSERT の二重にし、確かめをすり抜けた場合（`SignupRaceTest` は `existsById` に「いない」と答えさせる）でもパスワードが変わらないことを見る
- 回数制限・全体の上限・小文字だけの利用者名・CSRF・受け付けないときの 404・RP から来たときにログインの後で認可の要求に戻ること（`SignupTest`・`SignupCapTest`・`SignupDisabledTest`・`SignupRateLimiterTest`）
- 変異のカナリア（§7.22）に6件：追加を `save` にする・回数制限を外す・上限を外す・送り元があふれたら通す・IPv6 をアドレスごとに数える・大文字を許す。`run --only` で6件とも捕まった。reviewer 1周目の後に2件（バイト数を見ない・送り元をヘッダーから読む。`run --only` で2件とも捕まった）。全部で38件
- 動くもので確かめた：本物の PostgreSQL 17 に前の形の `users` の表を作ってから起動し、列が足され、Hibernate の `validate` が通り、登録・同じ名前での拒否・ログインができた
- reviewer 1周目（🔴2・🟡8）で直したこと：
  - R1：パスワードの上限を文字数だけで見ていて、日本語25文字（75バイト）で BCrypt の encode が例外を投げ、登録が 500 になった（テストで再現した）。UTF-8 で72バイトを超えたら断る（`PasswordValidationService`・`PasswordValidationServiceTest`）。再設定にも効く（既存の穴。ログインは失敗になるだけで 500 にはならないことも確かめた）
  - R2：`SIGNUP_ATTEMPTS_PER_HOUR` が1未満だと起動しないこと・変えたときの影響を README・`.env.example`・設定のコメントに書いた
  - Y1・Y2：送り元はアプリがヘッダーから読まない（`SignupTest`。`X-Forwarded-For`・`X-Real-IP`・`Forwarded` を変えても同じ送り元）。本物の Tomcat で、左に足した偽のアドレスを使わないこと（`SignupBehindProxyTest`）。偽れるかの確かめ方を `docs/deploy.md` §10.1 に。登録しただけではログインさせないことも assert する
  - Y3：送り元の形の確かめを数値のアドレスだけにした（英字で始まると `InetAddress` が名前を引きに行く）
  - Y4：限界と戻し方を `docs/deploy.md` §10 に。断った送信の WARN は送り元ごと・窓ごとに1回
  - Y5：利用者名が使われていることを隠さない判断を `docs/deploy.md` §1 に書き、§3.2 の `review/auth-enumeration` にも添えた
  - Y6：「約30日で消す」は出したまま、次の PR を30日以内に入れる。次の PR で一緒に消すものと、`sub` を使い回さないことを `docs/deploy.md` §10 に申し送った（→ v0.36 で入れた＝§7.30・`docs/deploy.md` §12）
- reviewer 2周目（🔴0・🟡6）で直したこと：送り元の形の確かめを「16進数か : で始まる」に（Y2）・上限の WARN も1時間に1回、ログを1回だけ出すことをテストで見る（Y3）・ASCII 以外では64文字を下回ることを判断として `docs/deploy.md` §10 に（Y4）・e2e でサーバへ送っていないことを数える（Y5）・右端の内部のプロキシを飛ばす形のテストと docs の件数（Y6）。users を消すだけでは止まらないものは書き足すだけにした（Y1 の案B。関連の行も消す SQL は次の PR）（→ v0.36 で入れた＝§7.30）
- CI で、前からある「テストの順番しだいで落ちる」弱さが出た：`CloudSettingsTest` は SPA の origin を変えて起動し、共有の H2 の `spa-client` の戻り先を書き換える。テストのファイルが増えて順番が変わり、その後に使い回された既定の起動で `PublicClientFlowTest` の4件が落ちた（手元で同じ順番＝`-Dsurefire.runOrder=alphabetical -Dtest=AuthorizationCodeFlowTest,CloudSettingsTest,PublicClientFlowTest` で再現した）。`CloudSettingsTest` に専用のメモリの DB を使わせた。設定を変えて起動するテストが、共有の DB の登録を書き換えないようにする
- 残り（指摘 Y7・Y8）：パスワードの拒否リストは7語だけで、漏えい済みとの照合が無い（§3.2 の既存の穴。誰でも登録できる入口で効き方が大きくなった。次の候補：よく使われるパスワードの一覧を同梱する。外のサービスに問い合わせる案は、通信と CA の判断＝`docs/deploy.md` §1 が増える）（→ v0.38 で、一覧を同梱して照合するようにした＝§7.32）。dev プロファイルを永続の DB で動かすと、誰かが `user` で登録した後に `DEMO_USER_PASSWORD` を入れて起動すると、ローダーがその行のパスワードだけを書き換える（本番と `run-local.sh` では起きない）
- 見張らないもの：Render の背後で送り元が正しく分かれるか（`docs/deploy.md` §10.1。置いた後に確かめる）。応答の時間差での利用者の列挙（利用者名が使われていることは画面で分かるので、守る意味が無い＝§1 の判断）

### 7.27 登録の回数制限の送り元を Cloudflare のヘッダーから取る（v0.33・2026-12-29）

§7.26 で「見張らないもの」にした「Render の背後で送り元が正しく分かれるか」を、置いた後に確かめた。失敗する送信を12回しても 429 にならなかった。Render の前に Cloudflare があることは確かめたが、作業用の環境の出口のアドレスも要求ごとに変わるので、原因は決めきれていない（`docs/deploy.md` §10.2）。どちらでも正しく数えられるよう、送り元を Cloudflare が入れる `CF-Connecting-IP` から取る（判断は案A）。

- テストでは見つけられなかった：テストの Tomcat は、利用者がつなぐ相手のプロキシが1段だけの形で確かめていた。前にもう1段、信じていない中継がある形は、置いてから気づいた。§10.1 の確かめを「置いた後にする」と書いておいたことで気づいた
- 確かめ方の穴：作業用の環境は出口のアドレスが変わるので、回数を数える確かめに向かない。置いた後の確かめをスマホからに直した（reviewer の指摘 Y1）
- reviewer 1周目（🔴1・🟡3）で直したこと：
  - R1：送り元のヘッダーの設定の既定を `X-Forwarded-For` にしていたので、`FORWARD_HEADERS_STRATEGY=none` の所でも Tomcat がプロキシのヘッダーを信じていた（Spring Boot は、この設定が空でなければ none でも Tomcat に信じさせる）。既定を空にし、本物の Tomcat で「none なら信じない」を見る `SignupWithoutProxyTest` を足した（直す前の既定で落ちることを確かめた）
  - Y1：上の原因と確かめ方を `docs/deploy.md` §10.2 で直した
  - Y2：properties の確かめも規約 `config/render-env` の ID で出し、見本（当たる・当たらない）を足した。§3 の表も直した
  - Y3：`SignupController` のコメントを、ヘッダー名を決め打ちしない書き方にした
- センサー：`SignupBehindCloudflareTest`（中継が変わっても同じ利用者として数える・別の利用者は別に数える）。設定を外すと落ちることを手で確かめた
- 規約 `config/render-env` を広げた：`render.yaml` の `CLIENT_IP_HEADER` が `CF-Connecting-IP` であること・`application.properties` がそれを Tomcat に渡す行（行頭から・既定は空。コメントにする・既定に値を入れると当たる）。テストの properties は本番のものを読まないので、どちらも字面で見る
- 変異のカナリア（§7.22）に2件：`render.yaml` の行を消す・`application.properties` の既定に `X-Forwarded-For` を入れる。全部で40件
- 見張らないもの：Cloudflare が利用者の書いた `CF-Connecting-IP` を上書きすること（置いた後に確かめる＝`docs/deploy.md` §10.2）

### 7.28 パスワードのログインの失敗の回数の制限（v0.34・2026-12-29）

置いた後の確かめの中で、ログインの画面に失敗の回数の制限が無いことに気づいた（`docs/deploy.md` §11。判断は案A）。誰でも登録できる入口（§7.26）で利用者が増えるので、パスワードの総当たりへの守りを先に入れた。

- 利用者名と送り元の組・送り元・利用者名の3つで数え、どれかが上限に達したら、パスワードを確かめる前に断る（`RateLimitedAuthenticationManager`・`LoginAttemptLimiter`）。入れ直しの画面も数える
- センサー：`LoginRateLimitTest`・`LoginPathVariantTest`・`LoginOutageTest`・`LoginAttemptLimiterTest`。テストの properties の上限は大きくした（MockMvc の送り元はどれも 127.0.0.1 なので、文脈を共有するテストどうしで数えが溜まり、順番しだいで落ちるのを避ける。§7.26 の `CloudSettingsTest` と同じ種類の弱さを先に塞いだ）
- 変異のカナリア（§7.22）に10件：断らない・送り元で数えない・利用者名で数えない・送り元を Tomcat が決めたものから取らない・成功で送り元の数まで戻す・断った送信も数える・入れ直しを数えない（ここまで1周目の後）・ログインと入れ直しを同じ表で数える・確かめられなかった送信も数える・入れ直しの成功で戻さない（2周目の後）。`run --only` で10件とも捕まった。全部で50件
- reviewer 1周目（🔴3・🟡3）で直したこと：
  - R1・R2：最初は、ログインのフィルタの前に別のフィルタを置いて数えていた。ログインのフィルタは利用者名の前後の空白を落とし、デコードした後のパスで受けるので、`" frank"` や `/%6Cogin` で数えを逃れられた。数える場所を認証マネージャーの中に移した。空白の変種のテストと、本物の Tomcat で `/%6Cogin` を確かめるテスト（そのパスでログインできることも確かめ、確かめが空振りしないようにした）を足した。「前に置いたフィルタと、本体が受ける要求がずれる」という種類の穴は、reviewer の観点の候補にする
  - R3：成功しても送り元・利用者名のそれまでの失敗を戻さないことを、テストとカナリアで見る
  - Y1：確かめる前に予約して、同時に送っても上限を超えないようにした（案A）
  - Y2：覚えておく数があふれたときの限界を `docs/deploy.md` §11 に書いた（案C）
  - Y3：入れ直しの画面の失敗も数える（案A）
- reviewer 2周目（🔴2・🟡2）で直したこと：
  - R1：この節の「見張らないもの」に入れ直しが残っていた・センサーの一覧の抜け・`.env.example` に起動が止まる条件が無かった
  - R2：入れ直しの利用者名を、内部 ID に印を付けてログインと同じ表で数えていた。ログインはいない名前も数えるので、ログインの利用者名にその文字列（印＋相手の内部 ID＝`sub`）を入れて失敗させると、相手の入れ直しを締め出せた。数えるときに種類（ログイン／入れ直し）を渡し、どちらの鍵にも種類の印を付けて分けた。印を付けた側だけでなく、利用者が自由に入れる側にも付けないと分かれない。これを reviewer の観点の候補にする（下の2つめ）
  - Y1：DB が落ちていて確かめられなかった送信を数えないこと（`LoginOutageTest`）・入れ直しの成功で組の数が戻ること、をテストとカナリアで見る（案A）
  - Y2：NIST の引き方を正確にした（連続した失敗を100回以下＝ここは1時間ごとに数え直すので、それより緩い。案A）
- reviewer の観点の候補（足していない。次に同じ種類の指摘が来たら §3.2 に足す）：「前に置いたフィルタと、本体が受ける要求がずれていないか」（1周目の R1・R2）・「利用者が自由に入れる文字列から作る鍵と、内部で作る鍵の名前空間が分かれているか」（2周目の R2）
- 作業の中で、変異のカナリアの一覧から前からある2件（`login-redirect-same-origin`・`login-redirect-needs-string`）を、入れ替えのつもりで `login-` で始まるものを消して一緒に消しかけた。`git diff` で消した行が無いことを確かめて戻した。一覧を書き換えるときは、id を名前の頭で選ばない
- 見張らないもの：Render の背後で送り元が正しく分かれるか（§7.27 と同じ。置いた後にスマホで確かめる）（→ 2026-12-29 に、登録とログインの両方で確かめた。`CF-Connecting-IP` を自分で付けた送信は Cloudflare が断った＝`docs/deploy.md` §10.2）

### 7.29 ADR の見張り（v0.35・2026-12-29）

利用者の依頼（2026-12-29）：ADR（`docs/adr/`）も PR のたびの見直しに入れ、直しの漏れが無いようにする。ADR は判断を上書きせずに足していくので、古い ADR が指すもの（テスト・節・環境変数・ファイル）が後の PR で変わっても気づきにくい。

- ガイド：
  - `/pre-pr` §3 に ADR の確かめを足した：戻せない判断なら足す・前の決めたことを変えたなら新しい ADR で置き換える・参照を変えたら直す・置いた後の結果を足す
  - §3.5 の「前の判断を変えた」に ADR を足した。§4 の PR の説明に ADR の番号（無ければ「なし」と理由）を書く
  - `docs/adr/README.md` に、参照の直しは上書きにあたらないこと・見張りを書いた。CLAUDE.md の「守ること」に ADR を足した
- センサー：
  - 規約 `docs/adr-sync`（§3.1。`DocsSyncRulesTest`）
    - 見本：当たらない2件（そろった ADR・置き換えた ADR）、当たる3件（一覧・見出し・状態の崩れ／指すものが無い）
    - 前だけ同じ節（§1 と §10）・前だけ同じ環境変数の名前を取り違えないことも見る
  - reviewer の `review/docs-sync`：戻せない判断の差分に ADR があるか・前の ADR と食い違うのに置き換えていないか（中身）
- わざと破って確かめた：0003 のテストの名前（`LoginOutageTest`）と節（§7.13）を、無い名前に変えると、2件とも行番号つきで落ちた（surefire の報告で見た。写しから戻した）
- 比べた案：
  - A 規約＋`/pre-pr`＋reviewer（採った。エージェントの判断で、PR で利用者に見てもらう）：字面の漏れは CI で必ず落ち、中身は reviewer が見る。規約の分だけテストが増える
  - B `/pre-pr` と reviewer だけ：テストが増えない。人とエージェントの見落としは残る（ADR は増えるほど見落としやすい）
  - C 何もしない：手間なし。ADR の参照が古くなっても誰も気づかない
- 変異のカナリアは足していない：守りの行（`src/main`）を変えていないため。規約そのものは、このクラスの中の見本で確かめる（§3.1 の決まり）
- reviewer 1周目（🔴2・🟡6）で直したこと：
  - R1：ADR に、指す節に無い事実を書いていた（作業用の環境の出口の数・スマホから登録できたこと）。ADR を §10.2 に合わせ、登録できたことは §10.2 に記録を足した
  - R2：CLAUDE.md のセンサーの行に ADR が無かった
  - Y1（案A）：番号が重なったときの文言が、相手でなく自分のファイルを名指ししていた。番号の重なり・見出しの入れ替え・一覧の同じ行・`Test#メソッド` の見本を足した
  - Y2（案A）：黙って見なくなる形を減らした（拡張子を足す・`Test#メソッド`・一覧の同じ行・「確かめ方」に読める参照が1つ以上）。残る形は §3.1 の限界に書いた
  - Y3（案A を少し変えた形）：既定の値は「決めたときの既定」として ADR に残し、今の値は ADR が指す docs を正とする。既定の値だけの変更では ADR を直さない。数え方・振る舞い・データの形を変えたら新しい ADR。「次の PR で入れる」とした分は、入れたときに元の ADR の「確かめ方」に足す（`docs/adr/README.md`・`/pre-pr`・reviewer・CLAUDE.md をそろえた）
  - Y4（案A）・Y5（案A）：`docs/deploy.md` §10.2 の古い行に「（→ …）」を添えた。出どころを「利用者の依頼」にそろえた（案A を採ったのはエージェント。利用者には PR で見てもらう）
  - Y6：§3.2 の表に、reviewer の観点のうち5つ（`review/docs-sync` など）の行が無い。前からの漏れで、この PR の外。別の PR で足す

### 7.30 登録から30日で自動で消す（v0.36・2026-12-29）

画面で約束している「約30日で消す」を入れた（`docs/deploy.md` §12・ADR 0001）。消すのは個人に結びつく行なので、消しすぎ（30日たっていない人・開発用の利用者・登録し直した別人・`client_credentials` の認可）と、消し残し（再設定のトークン・認可の記録・同意・パスキー・消した後にセッションで作られた行）の両方を見張る。

- センサー：`SignupExpiryTest`・`SignupExpiryFlowTest`・`SignupExpiryScheduleTest`
- 規約 `db/user-rows-expire`（§3.1。reviewer の指摘 Y5 の案A）：`schema.sql` の表がどれも、`SignupExpiryService` の `DELETE FROM 名前` にあるか、利用者に結びつかない表の一覧（`DocsSyncRulesTest.NOT_USER_ROWS`）にある。表を足して消し忘れても、`SignupExpiryTest` はその表を知らないので通るため。わざと消す行の表の名前を変えて、当たることを確かめた
- 変異のカナリア（§7.22）に11件：30日待たない・消す直前に条件を確かめ直さない・消せなかったのに先へ進む・認可の記録・同意・パスキーの利用者・パスキーの公開鍵・再設定のトークンを消さない・持ち主のいない行を掃除しない・掃除で利用者のものでない種類の認可まで消す・定期に予約しない。`run --only` で11件とも捕まった。全部で61件
  - はじめ「確かめ直さない」が生き残った（選んだ後に登録し直された場合のテストが無かった）。1人分を消すメソッドを直接呼ぶテストを足して捕まえた
  - 持ち主のいない行の掃除を足すと、1人分を消す行を壊しても、同じ回の掃除が代わりに消す。だから1人分の削除だけで消えることを、別のテストで見る（掃除は次の回まで待つことがあるので、1人分の削除で消えるのが本来の形）
- reviewer 1周目（🔴1・🟡5）で直したこと（どの案もエージェントが選んだ。戻せる直しなので、利用者には PR で見てもらう）：
  - R1：ADR 0001 の「確かめ方」に、入れた PR・カナリア・規約を足し、「関連」に §12・§7.30 を足した
  - Y1：消した後に残るセッションで作られた行が、持ち主のいないまま残り続ける → 案B（同じ回に持ち主のいない行も掃除する）。比べた案は `docs/deploy.md` §12
  - Y2：消す SQL を PostgreSQL で流していない → 手元の PostgreSQL 16 で2つのテストを流した。最初に本番で消える 2027-01-28 ごろに、Render のログを確かめる（§12）
  - Y3：「次の PR」の申し送りの矢印の漏れ（`docs/deploy.md` §10 の冒頭・§7.26）と、セッションも止まると読める書き方を直した
  - Y4：カナリアを5件足し、名前と中身が合わない id を `expiry-rechecks-before-delete` に直した
  - Y5：規約 `db/user-rows-expire` を足した。`docs/rfc-conformance.md` の `sub-stable` の確かめに `SignupExpiryFlowTest` を足した（消すことで利用者名が空き、登録し直せるようになったため）
- reviewer 2周目（🔴0・🟡3）で直したこと（同じく、エージェントが選び、PR で見てもらう）：
  - Y1：掃除で外す認可の種類を、除外の並び（`client_credentials` 以外）から、許す並び（`authorization_code` だけ）にした。デバイスフローなどを足しても、やりかけの認可を消さない向きに倒れる。テストにデバイスフローの行を足し、カナリアを `expiry-orphans-only-user-grants` に直した
  - Y2：ADR 0001 の「状態」「決めたこと」の「次の PR」に「（→ PR #40 で入れた）」を添え、`docs/adr/README.md` の決まりにも足した
  - Y3：判断の出どころ（エージェントが選び、PR で見てもらう）を、ここと `docs/deploy.md` §12 に書いた
- テストの文脈：消すテストは自分の H2 を使う（共有の DB の行を消すと、ほかのテストの順番で結果が変わる。`CloudSettingsTest` と同じ）。定期の処理はテストの設定で止め、予約を見るテストは終わったら文脈を閉じる（残すと、後のテストの間に共有の DB で動く）
- 見張らないもの：Render の上で本当に1時間ごとに動くか（止まっている間は動かない＝`docs/deploy.md` §12 の限界）。消す SQL が PostgreSQL で通るかは CI では見ない（手元で一度流した）。置いた後に Render のログで確かめる

### 7.31 reviewer の観点の表の抜けを足し、ずれを見張る（v0.37・2026-12-29）

PR #39 の reviewer の指摘 Y6（§7.29 で別の PR に回した）：§3.2 の表に、`harness-reviewer.md` にある観点のうち5件（`review/authz-boundary`・`review/sensitive-data`・`review/test-mutation`・`review/rule-canary`・`review/docs-sync`）が無かった。reviewer に観点を足すとき、§3.2 に書く手順が無かったため。

- 直したこと：§3.2 に5行を足した（見ることは reviewer の表から写し、今の気になる点は今の守りの節を指す）
- センサー：規約 `docs/reviewer-viewpoints`（§3.1）。2つの表の観点ID が1つずつそろっているかを見る。見本は `DocsSyncRulesTest`（そろっている・片方だけ・同じ表に2度・表の外に書いた ID は数えない）
  - 比べた案（エージェントの判断で、戻せる。PR で見てもらう）：A 規約で見る（採った。書き忘れが CI で落ちる）／B `/pre-pr` の確かめに「観点を足したら §3.2 にも」と書く（軽いが、人と AI の注意頼み）／C 表を1つにして、片方からもう片方を指す（ずれは無くなるが、reviewer は自分の定義だけを読むので、§3.2 の「今の気になる点」を reviewer に持たせるか、全体像を失うかになる）
- わざと壊して確かめた：reviewer の表の1行の観点ID を変えると、両方の向き（reviewer にだけある・§3.2 にだけある）で当たった
  - はじめは片方の向きだけ当たった。観点ID を小文字・数字・`-` の形だけ数えていたので、壊した ID（`review/rule-canaryX`）が表の行として数えられなかった。バッククォートの中を形を問わず数えるように直し、見本（大文字・`_` を含む ID）を足した
- reviewer 1周目（🔴0・🟡4）で直したこと（どれもエージェントが選び、PR で見てもらう）：
  - Y1：表の中の行が `| `review/…` |` の形で読めない（空白の数・バッククォート無し・打ち消し線・字下げ）と、黙って数えずに見逃していた → 表の見出しの行と区切りの行のほかは、読めなければ当てる（`config/render-env` の「読めない書き方は黙って見逃さない」とそろえた）。読めない行・空の表・reviewer 側の見出し無しの見本を足した
  - Y2：§3.2 にだけある観点の直し方に「やめたと書いて残す」とあり、従っても違反が消えなかった → 「reviewer に足すか、§3.2 から消す（やめた経緯は §7 に書く）」に直した。やめた観点を打ち消し線で表に残す書き方はしない（Y1 とそろえた）
  - Y3：`review/authz-boundary` の今の気になる点の根拠を、`SecurityConfig` の `permitAll` の一覧に替えた（`/webauthn/**` を URL の段で通していることと、§7.17 の残り）
  - Y4：根拠の節の違い（`docs/deploy.md` §12）・すぐ古くなるカナリアの件数を消した・§3.1 の行に Stop フックの注を足した
- reviewer 2周目（🔴0・🟡3）で直したこと（同じく、エージェントが選び、PR で見てもらう）：
  - Y1：読めない行の見本が、両方の表にある観点を崩していたので、反対向きの「〜に無い」で当たり、読めない行の処理を消しても通っていた → 片方の表にだけある崩れた行の見本を足し、6形の見本は件数（2件）まで確かめるようにした
  - Y2：「観点ID」という言葉を含む行をすべて見出しとして飛ばしていたので、見ることにその言葉を含む観点を黙って見逃せた → 最初のセルがちょうど `観点ID` の行だけを見出しとし、見本を足した
  - Y1・Y2 の直しは、直しを外す（読めない行を黙って飛ばす・見出しの判定を「観点ID を含む行」に戻す）と、どちらも `DocsSyncRulesTest` が落ちることを確かめた
  - Y3：`review/authz-boundary` の今の気になる点に、管理用のチェーン（`health`・`prometheus`）と、登録の再認証（§7.13）を足した
- 見本の効き目の確かめ（直しを外すと見本が落ちるか）を `/pre-pr` に足すか（2026-12-29 利用者判断：**案B 今は足さない**）：この PR で、見本が効いていないことに reviewer の2周目で初めて気づいた。比べた案：A `/pre-pr` の §3 に「規約を足したら、直しを外して見本が落ちるか確かめる」を足す（レビューより前に見つけられるが、確かめの手間が増える）／B 今は足さず、reviewer に任せる（手間が増えない。今回は reviewer が見つけられた）。今後の運用で、AI が見本の効き目の確かめを漏らしたら（見本が効かない規約を、reviewer より前に気づかずに出したら）、案A に切り替えるかを検討する（2026-12-29 利用者。PR #41 のコメント）
- 見張らないもの：「見ること」の文言の食い違い（reviewer の表は詳しく、§3.2 は要約なので、同じにはしない）

### 7.32 よく使われるパスワードを断る（v0.38・2026-12-31）

§7.26 の残り（指摘 Y7）：拒否リストが7語だけで、最短の8文字に届くのは3語だった。Django に入っている一覧を同梱し、登録と再設定で照合する。判断と比べた案は ADR 0004。

- センサー：`PasswordValidationServiceTest`・`SignupTest`・`PasswordResetFlowTest`
  - 再設定の画面には、パスワードの決まりで断るテストが無かった（コントローラーの確かめを消しても落ちなかった）。断られてもリンクを使い切らないことと一緒に足した
- 変異のカナリア（§7.22）に6件：照合しない・大文字小文字をそろえない・小文字にするときに環境の言語を使う・一覧の語の数を見ない・再設定で決まりを見ない・登録で決まりを見ない。`run --only` で6件とも捕まった。全部で67件
- 原文を確かめて分かったこと：NIST SP 800-63B-4 §3.1.1.2 の、この件に関わる要求
  - 一覧と照合する・部分でなく全体で照合する・断った理由を伝える（SHALL）→ 満たす
  - 選び方の案内を出す。断った後は特に大事（SHALL）→ 画面の説明に1文足した
  - 回数の上限に達する前に当てられそうなものを防げる大きさ（SHOULD）→ 足りない（ADR 0004 の「残る限界」）
  - パスワードだけのログインでは15文字以上（SHALL）→ **満たさない**（8文字）。利用者に見える仕様なので、この版では変えずに判断を仰ぐ（→ 2026-12-31 利用者判断：8文字のまま。一覧の大きさも今のまま。比べた案は ADR 0004）
- `harness-reviewer`（1周目）：🔴1・🟡4。すべて直した
  - R1：ADR が「通る例」に挙げた `password1!` は一覧にあり、断られる。確かめずに書いた例だった。一覧に無い例に替え、同じ語をテストに足した
  - Y1：選び方の案内（上の SHALL）が抜けていた。Y2：一覧の大きさと試せる回数の関係を ADR に書いた。Y3：最短を上げると起動が止まることを ADR とコードに書いた。Y4：登録の側のカナリアを足した
  - ついでに直した前からの穴：利用者名を含むかの確かめも、小文字にするときに環境の言語を使っていた
- `harness-reviewer`（2周目）：🔴0・🟡0
- 見張らないもの：一覧の中身が新しいか（更新は手で差し替える。差し替えたら `src/main/resources/common-passwords.LICENSE.txt` の版と SHA-256 も直す）

## 8. 段階3：収集ルーチンと週次レポート（v0.10・2026-12-11）

各段は自分の手元に事象を出すまで（§7.1 の事象の口）。それを週1回 `harness-data` に集め、数字のレポートを出す。

### 8.1 入れたもの

| 部品 | 置き場所 | 備考 |
|---|---|---|
| 収集とレポート | `.claude/hooks/harness_collect.py` | `collect`：CI の実行（アーティファクト `harness-events`。期限切れなら **`build` ジョブの結果**から `ci/result` だけを作る＝`recorded_by: collect:run`。`slo-rules` の結果は使わない＝CLAUDE.md「記録するのは `build` ジョブだけ」）と、マージされた PR の説明の隠しブロック（stop・pre-pr・reviewer。v0.18 から human＝§7.12）と `pr/merged` を、`events/YYYY-MM.jsonl` に追記する。済んだ実行（実行 id と `run_attempt`）と PR は `state.json` に覚えて2度入れない。再実行で `run_attempt` が増えた実行は、`build` ジョブの結果から `ci/result` を作り直す（前の回のアーティファクトと見分けられないので、再実行ではアーティファクトを読まない。レポートは同じコミットの最後の結果を使う）。`report`：`reports/YYYY-Www.md`（既定は前の週） |
| 定期実行 | `.github/workflows/harness-collect.yml` | 毎週月曜 01:23 UTC（10:23 JST）と手動（`workflow_dispatch`。週を指定できる）。`harness-data` に書くのはこのワークフローだけ（書き手を1つ）。初回はマージ後に手動で1回動かし、今までの分を取り込む（2026-12-11 利用者判断・PR #12 案A） |
| テスト | `.claude/hooks/tests/test_harness_collect.py` | 22件。偽の `gh` を PATH に置き、別プロセスで呼ぶ（§7.1 のフックのテストと同じ考え方）。CI の `build` で流れる |
| 記録の置き場所 | 孤立ブランチ `harness-data` | `events/`（追記のみ）・`reports/`・`state.json`・`README.md`。main と履歴を共有しない |

### 8.2 守り

- **外から来る文字列**：PR 説明と CI のアーティファクトはデータとして JSON の行を読むだけ。出どころは stop・pre-pr・reviewer（v0.18 から human も。このリポジトリのブランチから出た PR だけ＝§7.12）、CI のアーティファクトは ci だけを受け付け、outcome・severity は列挙、ルールIDと `at` は形（ルールIDは英数字と `_./-`、`at` は `YYYY-MM-DDThh:mm:ssZ`）で絞り、値は300字で切り、改行・制御文字は空白にする。知らないキー・入れ子は捨てる。`at` は月のファイル名と週を決めるので、形が違えば API の時刻（PR はマージの時刻・CI は実行の時刻）を入れ、ファイル名の前にも月の形を確かめる（`events/` の外に書かせない）
- **集計の元は API から作ったものだけ**：`ci/result`・`pr/merged` は PR 説明からは受け付けず（`harness/stop-block` も出どころ stop からだけ）、レポートも `recorded_by` が `collect:run`・`collect:artifact`・`collect:pr` のものだけで main-red・merged-red・マージされた PR を数える（PR 説明に偽の success や main-red を書いても数字は変わらない）
- **CI のアーティファクトも外から来る**：fork からの PR の実行は fork 側のスクリプトが `ci.jsonl` を書くので、このリポジトリのブランチからの実行（`head_repository`）でなければアーティファクトを読まず、`build` ジョブの結果だけを使う。`pr`・`commit`・`run` はアーティファクトの値でなく API の値で上書きする
- **書き込み権限**：`contents: write` を持つのは定期実行のワークフローだけで、`pull_request` では動かない（PR のコードが書き込み権限で動くことはない）。取り出し（checkout）は2つとも `persist-credentials: false` にし、トークンは push の段でだけ渡す（外の入力を処理するあいだ、書き込みトークンをディスクに置かない。ただし収集の段の環境変数 `GH_TOKEN` は同じトークン＝§8.5）。これで足りるとして、ジョブは分けない（2026-12-11 利用者判断・PR #12 案A。外の入力の扱いを広げるときに分ける）。ビルド用の `ci.yml` は今までどおり `contents: read`（ビルドの CI には書き込み権限を渡さない。§4）
- **public**：事象はファイル・ルールID・1行の要約まで（§1）。収集は記録の中身を増やさない

### 8.3 レポートの中身

0. 運用の破れ（先頭）：`main-red`・`merged-red`（マージした PR の最後のコミットの CI が緑でない）・最後のコミットの CI の記録が無い PR
1. 全体：マージされた PR・CI の実行の結果・出どころごとの事象の行数
2. 漏れ（★主指標）：その週にマージされた PR の指摘を、初めて捕まった段（stop → pre-pr → reviewer → ci → human → escape）で数える。同じ PR・ルール・場所は1件。抑止（allowed）は入れない
3. 頻出：何度も止まるルール（ガイドが弱い候補）と Stop フックが止めた回数
4. 抑止（`rules:allow`）：緩める方向の変化なので別に出す
5. `harness-reviewer` の観点ごとの誤検知（wontfix・false-positive の割合）
6. センサーの穴（`gap/*`）
7. この数字の限界

改善の提案はしない。数字を人が読んで判断する（AI の提案 PR は段階3の残り）。

### 8.4 確かめたこと

- 実データ（2026-12-11 時点：CI の実行 31・マージされた PR 11）で `collect` を流し、76件を取り込んだ。もう一度流して0件（2度入れない）。CI のアーティファクトはすべて期限切れだったので、`ci/result` は実行の情報から作られた。2026-W41〜W43 のレポートを出し、W43 では PR #9〜#11 の reviewer の指摘16件が漏れの表に出た
- わざと破って確かめた（どれも `test_harness_collect.py` が落ちる）：outcome の列挙を外す／済んだ実行を覚えない／漏れを初めての段でなく最後の段で数える／抑止を漏れに入れる／merged-red を最初の CI で判定する／マージされていない PR も入れる／PR 説明の human も受け付ける（v0.10 の時点。v0.18 で受け付けるように変えた＝§7.12）。（`harness-reviewer` の指摘で直した後）実行全体の結果を使う／`at` の形を確かめない／月の形を確かめない／fork の実行のアーティファクトを読む／アーティファクトの pr・commit をそのまま使う／`run_attempt` を見ない／制御文字を残す。（2周目の後）再実行でもアーティファクトを読む／PR 説明の ci/result・pr/merged を受け付ける／出どころが stop でない stop-block を受け付ける／レポートで `recorded_by` を見ない
- `harness-reviewer`（1周目）：🔴2件（期限切れのときに実行全体の結果を使い `slo-rules` だけの失敗も main-red にする・外から来た `at` をファイル名に使う）と🟡3件（fork の実行のアーティファクト・再実行・書き込みトークンの置き場所）を直した。実データでは成功以外の CI の実行が無かったので、2026-W41〜W43 のレポートの数字は直す前と同じ。2周目：🔴0件・🟡4件。再実行のアーティファクト・PR 説明からのメタのルール・docstring の食い違いを直した。`state.json` の古い形式（1周目の版）は `harness-data` に書かれる前に直したので、移行の処理は入れていない

### 8.5 残り

- （v0.18 でチャットでの指摘は `human` の口で集めるようにした＝§7.12）人のレビュー（PR のレビューコメント）とマージ後の不具合（`fix` のコミットが元の PR を指すもの）の収集。人のコメントは Claude が利用者のアカウントで書いたものと見分ける方法から決める
- 改善の提案（再生つきの提案 PR）。~~数字のレポートが何週か溜まってから~~ → v0.27 で1回目を手で行った（§7.21）。定期にするか（Claude の定期タスクで提案 PR を作る等）は、手で数回回してから決める
- ほかのリポジトリに写すときに、共通部分（`harness_collect.py`・ワークフロー）を切り出す（§4 の共通化＝案A）
- Stop フックの事象は、PR 説明に移したものだけが入る（PR を作らずに終わったセッションの分は無い）
- 収集の段でも書き込みできるトークンが環境変数にある。外の入力の扱いを広げる（コメント本文を読む等）ときは、収集（読み取りだけのジョブ）と push（書き込みのジョブ）を別のジョブに分ける
