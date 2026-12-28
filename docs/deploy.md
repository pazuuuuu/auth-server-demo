# クラウドに置く（Render・Supabase）

v0.1（2026-12-28。認可サーバを Render の無料枠に Docker で、ブラウザだけで動くテスト用 RP（SPA）を静的サイトで置き、DB は Supabase。スマホのブラウザから試すため）。

## 1. 判断（2026-12-28 利用者）

| 問い | 決定 | 比べた案 |
|---|---|---|
| どこに置くか | Render の無料枠（シンガポール）＋ Supabase | 手元の PC＋トンネル（PC がスリープで止まる）／Cloud Run（支払い情報が要る）／有料で常に動かす（2026-12-12 の比較＝`docs/test-rp.md` §4） |
| DB | 止まっていた Supabase のプロジェクト（ムンバイ）を起こし直して使う | シンガポールに作り直す（Render と同じ地域で DB の呼び出しが速いが、作り直しになる） |
| 誰がログインできるか | 誰でも登録できる画面を作る（次の PR）。入力は利用者名とパスワードだけ。守りは回数制限・全体の上限・一定の日数で自動で消す | 自分のデモ利用者だけ（いたずらの心配はほぼ無いが、ほかの人が自分のスマホで試せない）／メールで確かめる（送信サービスの鍵と個人情報が要る）／パスキーだけで登録（流れを作り直すので大きい）／人かどうかの確かめ（外のサービスの鍵が要る） |
| 置く RP | SPA だけ（静的サイトは無料でも止まらない） | サーバー側の RP も（Java のサービスがもう1つ増え、15分で止まるものが2つになる） |
| 公開する URL | Render が付ける `https://<名前>.onrender.com` | 独自ドメイン（取得と DNS の設定が要る）。要るようになったら新しい判断として決める。そのときパスキーは登録し直し |

## 2. 入れたもの

| 部品 | 中身 |
|---|---|
| `Dockerfile` | 2段階（Maven で jar を作る → JRE だけの像）。テストは CI で流すので流さない。root でない利用者で動かす。メモリは §5 |
| `.dockerignore` | 入れるのは `mvnw`・`.mvn/`・`pom.xml`・`src/main` だけ |
| `render.yaml` | Render の Blueprint。認可サーバ（`auth-server-demo`・Docker）と SPA（`auth-server-demo-spa`・静的サイト）。秘密と、作るまで決まらない URL は `sync: false`（Render の画面で入れる） |
| 設定 `SPA_ORIGIN`（`app.spa-origin`） | SPA の origin。redirect_uri・ログアウト後の戻り先・CORS がこの1つになる。https か、http の `127.0.0.1`・`[::1]` だけ。形が違えば起動しない。無ければ手元の `http://127.0.0.1:9100` |
| `schema-postgresql.sql` | PostgreSQL のときだけ `schema.sql` の後に流す（`spring.sql.init.platform=postgresql`・`schema-locations` で順番を決める）。全部の表の RLS を有効にする（§4）。手元の H2（`scripts/run-local.sh`）は platform を `h2` にして読まない |
| 設定 `PORT`（`server.port`） | 待ち受けのポート。Render が渡す。無ければ 8080 |
| 設定 `FORWARD_HEADERS_STRATEGY`（`server.forward-headers-strategy`） | Render では `native`。TLS を終端するプロキシが付けた `X-Forwarded-Proto` 等を信じて、元の https を知る。無いとパスキーでログインしても RP に戻らない（`docs/test-rp.md` §6.1）。既定は `none` |

テスト：`CloudSettingsTest`（本物の Tomcat を立てる。設定で渡した SPA の origin が戻り先と CORS の両方になり、手元の既定は通らない／`native` でプロキシの https を信じ、リダイレクト先が https になる。ヘッダーが無ければ http のまま）、`OidcClientRegistrationTest`（SPA の origin の形の表・形が違えば起動の時点で止まる）。`CloudSettingsTest` は、事前確認（2つ目のチェーンが答える）と実際の GET（1つ目のチェーンが答える）の両方で CORS を見る。変異のカナリアの一覧に6件を足した（RLS の SQL を流す platform の行を消す・起動時の確かめを消す・http の localhost を通す・CORS が設定を見ない＝2つのチェーンそれぞれ・SPA の戻り先が設定を見ない。どれも killed）。規約 `config/render-env`（`DocsSyncRulesTest`）が、`render.yaml` に秘密の値が書かれていないことと、`FORWARD_HEADERS_STRATEGY` が `native` であることを見る。規約 `db/rls-all-tables` が、`schema.sql` の表すべての RLS を `schema-postgresql.sql` で有効にしていることと、それを流す設定を見る（`docs/harness.md` §7.23）。

わざと壊して確かめた（どれもテストが落ちる）：テストの `native` を `none` にする／CORS が設定を見ない／SPA のクライアントの登録が設定を見ない／http の localhost を通す／起動時の確かめを外す。

## 3. 置く手順（利用者が行う）

秘密（DB のパスワード・署名鍵）は Render の画面にだけ入れる。チャット・PR・コミットに貼らない。

1. **Supabase**（このアプリ用のプロジェクト）
   - Data API を使わない設定にする（§4 の守り）
   - SQL エディタで `select tablename, tableowner, rowsecurity from pg_tables where schemaname = 'public';` を流し、表がもうあれば持ち主が `postgres`（アプリがつなぐ役割）であることを見る。違うと、起動のたびに RLS を有効にする所で止まる
   - 画面上の「Connect」から **Session pooler** の接続先を見る（ホスト・ポート 5432・利用者 `postgres.<プロジェクトの ref>`）。直接の接続先（`db.<ref>.supabase.co`）は IPv6 だけで、Render からは届かない
   - DB のパスワードが分からなければ、設定画面で作り直す
2. **署名鍵**を手元で作る：`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out signing-key.pem`。中身を Render に貼った後、ファイルは手元で消すか安全な所に置く
3. **Render**：GitHub と連携し、New → Blueprint でこのリポジトリを選ぶ（`render.yaml` を読む）。聞かれる値：
   - `APP_ISSUER`・`APP_BASE_URL`：`https://auth-server-demo.onrender.com`（名前が使われていれば Render が後ろに文字を足すので、作った後に本当の URL で直す）
   - `SPA_ORIGIN`・SPA の `VITE_AUTH_ISSUER`：それぞれ相手の URL（`https://auth-server-demo-spa.onrender.com` と、上の `APP_ISSUER`）
   - `DB_URL`：`jdbc:postgresql://<pooler のホスト>:5432/postgres?sslmode=require`、`DB_USERNAME`：`postgres.<ref>`、`DB_PASSWORD`
   - `JWT_SIGNING_KEY`：2. の PEM（改行ごと貼る）
4. 作られた2つの URL が 3. で入れた値と違えば、環境変数を直して両方を作り直す（Manual Deploy）。**パスキーを登録する前に** URL を確定させる（issuer のホストがパスキーの RP ID になる）
5. §6 の確かめをする

`render.yaml` を変えずに main へマージすると、認可サーバは `src/main`・`pom.xml`・`Dockerfile`・`.mvn`・`mvnw`・`.dockerignore` が変わったときだけ作り直す（docs だけの変更で再起動しない）。作り直すと、ログインのセッションは消える。

## 4. 守り

- **DB の Data API**：Supabase は `public` スキーマの表を Data API（PostgREST）で外に出す。表に RLS が無く Data API が開いていると、公開された anon キーで利用者のパスワードのハッシュ・認可・トークンを読み書きできてしまう（2026-12-28 に起こし直したときに Supabase の診断で見つかった）。壁を2枚にした：
  1. Data API を切る（§3 の 1.。アプリは Data API を使わず、JDBC で直接つなぐ）
  2. 起動のたびに `schema-postgresql.sql` が全部の表の RLS を有効にする。ポリシーは作らないので、anon・authenticated の役割からは1行も見えない。表の持ち主（アプリがつなぐ役割）は RLS を通らない。手元の PostgreSQL 17 で、空の DB からの起動・2回目の起動の両方で通り、読む権限を渡した持ち主でない役割から0行しか見えないことを確かめた（2026-12-28）。表の持ち主がアプリのつなぐ役割と違うと、起動で止まる
- **管理用ポート**（8081・`/actuator/prometheus`・`/actuator/health`）：Render は1つのポート（`PORT`）にしか外からの要求を通さないので、外には出ない。Prometheus での収集は、まだしていない（§7）
- **秘密**：`sync: false` の値は Render の画面にだけ入る（このリポジトリにも Blueprint にも残らない）
- **プロキシのヘッダー**：`native` は、Tomcat が内部のアドレス（10.x・172.16〜31.x・192.168.x 等）から来た要求のヘッダーだけを信じる。Render は外からの要求を自分のプロキシ経由でしか通さない。プロキシのアドレスが内部の範囲でなければヘッダーは使われず、リダイレクト先が http のままになる（§6 で確かめる）

## 5. メモリ（無料枠は 512 MB）

手元で `docker run --memory=512m` と PostgreSQL 17 で動かして測った（2026-12-28）：起動 約5秒、起動直後 235 MiB、ログイン画面・ディスカバリ・JWKS・失敗するログインを各200回の後 249 MiB。ヒープはコンテナのメモリの 60%（`-XX:MaxRAMPercentage=60`）、GC は Serial。メモリが尽きたら JVM を止める（`ExitOnOutOfMemoryError`。Render が起こし直す）。

この確かめで、今の `schema.sql` が PostgreSQL 17 でそのまま通ることも分かった（テストは H2）。

## 6. 置いた後の確かめ

- `https://<認可サーバ>/.well-known/openid-configuration` の `issuer` が `APP_ISSUER` と同じ
- `curl -sI https://<認可サーバ>/` の `Location` が `https://` で始まる（http なら §4 のプロキシのヘッダーが効いていない）
- Supabase の anon キー（公開のキー）で Data API を呼んでも、表が読めない：`curl -s "https://<ref>.supabase.co/rest/v1/users?select=username" -H "apikey: <anon キー>"` がエラーか空（`[]`）を返す（Data API を切っていればエラー。ここで分かるのは1枚目の壁だけ）
- 2枚目の壁（RLS）：SQL エディタで §3 の 1. の SQL を流し、8つの表すべてが `rowsecurity = true`。Supabase の Security Advisor に「RLS はあるがポリシーが無い」と出るのは、ポリシーを作らずに全部を閉じているためで、想定どおり
- SPA を開き、ログインの画面まで行って戻れる（登録の画面が入るまでは、利用者がいないのでログインはできない）
- 登録の画面が入ったら（次の PR）：スマホで登録 → パスワードでログイン → パスキーを登録 → パスキーでログインして SPA に戻る

## 7. 限界・残り

- 無料枠の認可サーバは 15分アクセスが無いと止まり、次のアクセスで起動に1分ほどかかる。Supabase の無料枠も、使わない日が続くと止まる。人に見せる前に一度開いておく
- 再起動・作り直しで、ログインのセッションは消える（保存していない）。署名鍵を替えると、発行済みのトークンは検証できなくなる（替えるときは、前の鍵の公開鍵を `JWT_PREVIOUS_PUBLIC_KEYS` に並べる＝`docs/SLO.md` §7）
- 登録の画面（次の PR）
- Prometheus での収集と SLO の見直し（`docs/SLO.md` §6・§7.1）。デプロイして実績がたまってから
- `Dockerfile` を CI では作っていない。壊れていれば Render の作り直しが失敗し、前の版が動き続ける
- DB の接続は `sslmode=require`（通信は暗号にするが、相手の証明書は確かめない）。DB への通信はインターネットを通るので、誰でも登録できるようにする前（次の PR）に、Supabase の CA 証明書で確かめる `verify-full` にする
- メモリの上限の和（ヒープ 60%・Metaspace・コードキャッシュ・スレッドのスタック）は 512 MB を超えうる。測ったのは軽い負荷だけ。Render のメモリの表示と再起動の記録を見て、足りなければ Tomcat のスレッド（`SERVER_TOMCAT_THREADS_MAX`）・DB の接続の数（`SPRING_DATASOURCE_HIKARI_MAXIMUM_POOL_SIZE`）・`MaxRAMPercentage` を下げる
- DB はムンバイ、認可サーバはシンガポール。1回のログインで DB を何度も呼ぶので、そのぶん遅い
