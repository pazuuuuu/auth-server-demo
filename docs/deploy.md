# クラウドに置く（Render・Supabase）

v0.10（2026-12-31。登録と再設定で、よく使われるパスワードを断る＝§10・ADR 0004。v0.9＝2026-12-29。登録から30日で自動で消す＝§12。v0.8＝置いた後の確かめの結果＝§10.2・§11。判断の記録を `docs/adr/` に足した。v0.7＝パスワードのログインの失敗の回数の制限＝§11。v0.6＝登録の回数制限の送り元を Cloudflare の `CF-Connecting-IP` から取る＝§10.2。v0.5＝誰でも登録できる画面＝§10。v0.4＝`verify-full` への切り替えの記録と、sslmode の書き違いのメッセージ＝§9。v0.3＝DB の接続を `verify-full` にした＝§4・§9。v0.2＝実際に置いて分かったこと＝§8・手順の直し・鍵の形が崩れたときのメッセージ。v0.1＝2026-12-28。認可サーバを Render の無料枠に Docker で、ブラウザだけで動くテスト用 RP（SPA）を静的サイトで置き、DB は Supabase。スマホのブラウザから試すため）。

## 1. 判断（2026-12-28 利用者）

| 問い | 決定 | 比べた案 |
|---|---|---|
| どこに置くか | Render の無料枠（シンガポール）＋ Supabase | 手元の PC＋トンネル（PC がスリープで止まる）／Cloud Run（支払い情報が要る）／有料で常に動かす（2026-12-12 の比較＝`docs/test-rp.md` §4） |
| DB | 止まっていた Supabase のプロジェクト（ムンバイ）を起こし直して使う | シンガポールに作り直す（Render と同じ地域で DB の呼び出しが速いが、作り直しになる） |
| 誰がログインできるか | 誰でも登録できる画面を作る（→ v0.5＝§10）。入力は利用者名とパスワードだけ。利用者名が使われていることは画面で分かってよい（2026-12-28。登録を受け付けている間は、利用者名の有無を隠さない）。守りは回数制限・全体の上限・一定の日数で自動で消す | 自分のデモ利用者だけ（いたずらの心配はほぼ無いが、ほかの人が自分のスマホで試せない）／メールで確かめる（送信サービスの鍵と個人情報が要る）／パスキーだけで登録（流れを作り直すので大きい）／人かどうかの確かめ（外のサービスの鍵が要る） |
| 置く RP | SPA だけ（静的サイトは無料でも止まらない） | サーバー側の RP も（Java のサービスがもう1つ増え、15分で止まるものが2つになる） |
| DB の証明書を確かめる CA をどこで信頼するか（2026-12-29・v0.3） | Java の信頼する CA の一覧（`cacerts`）に Supabase のルート CA を足し、`DefaultJavaSSLFactory` で使う。Supabase が公開の CA に替えても通る。見直すきっかけ：この JVM から外へ HTTPS を出す機能を足すとき（Supabase の CA がそこでも信頼される） | DB の接続だけに絞る（`sslrootcert` で CA のファイルを指す。信頼の範囲は狭いが、Supabase が CA を替えると起動で止まる） |
| 公開する URL | Render が付ける `https://<名前>.onrender.com` | 独自ドメイン（取得と DNS の設定が要る）。要るようになったら新しい判断として決める。そのときパスキーは登録し直し |

## 2. 入れたもの

| 部品 | 中身 |
|---|---|
| `Dockerfile` | 2段階（Maven で jar を作る → JRE だけの像）。テストは CI で流すので流さない。root でない利用者で動かす。メモリは §5 |
| `.dockerignore` | 入れるのは `mvnw`・`.mvn/`・`pom.xml`・`src/main` だけ |
| `render.yaml` | Render の Blueprint。認可サーバ（`auth-server-demo`・Docker）と SPA（`auth-server-demo-spa`・静的サイト）。秘密と、作るまで決まらない URL は `sync: false`（Render の画面で入れる） |
| 設定 `SPA_ORIGIN`（`app.spa-origin`） | SPA の origin。redirect_uri・ログアウト後の戻り先・CORS がこの1つになる。https か、http の `127.0.0.1`・`[::1]` だけ。形が違えば起動しない。無ければ手元の `http://127.0.0.1:9100` |
| `schema-postgresql.sql` | PostgreSQL のときだけ `schema.sql` の後に流す（`spring.sql.init.platform=postgresql`・`schema-locations` で順番を決める）。全部の表の RLS を有効にする（§4）。手元の H2（`scripts/run-local.sh`）は platform を `h2` にして読まない |
| `src/main/docker/supabase-root-2021.crt` | Supabase のルート CA（`Supabase Root 2021 CA`。公開の証明書で秘密ではない。期限 2031-04-26。SHA-256 の指紋 `80:70:25:AD:…:CA:FA`）。`Dockerfile` が Java の信頼する CA に足す（公開の CA もそのまま信頼する） |
| `DatabaseTls` | DB の URL が PostgreSQL で、手元（localhost・127.0.0.1・::1）でなければ、`sslmode=verify-full` でないと DB につなぐ前に起動を止める。`sslfactory` は `DefaultJavaSSLFactory`・`LibPQFactory` だけ、`sslhostnameverifier` は止める。見るのは作られた DataSource の実物（`spring.datasource.hikari.*` の上書き・ドライバに渡る properties も含む）。Hikari でない DataSource なら止める。URL はドライバ自身の解析で読む。メッセージに URL は出さない |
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
   - DB のパスワードが分からなければ、「Connect」の画面の「Reset database password」で作り直す（Render の起動で `password authentication failed` ならこれ＝§8）
2. **署名鍵**を手元で作る：`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out signing-key.pem`。`head -1 signing-key.pem` が `-----BEGIN PRIVATE KEY-----` なら正しい形。中身を Render に貼った後、ファイルは手元で消すか安全な所に置く
   - **メモのアプリ・テキストエディタを通さない**。`-` が長いダッシュに変わる・最初か最後の行が欠けることがある（§8）。ターミナルから直接クリップボードへ写す（Mac：`awk 'NF {printf "%s\\n", $0}' signing-key.pem | pbcopy`＝改行を文字どおりの `\n` にした1行。アプリはこれも読む）。**写した後は、ほかのものをコピーせずにすぐ貼る**（チャットのコマンドなどをコピーすると上書きされる）
3. **Render**：GitHub と連携し、New → Blueprint でこのリポジトリを選ぶ（`render.yaml` を読む）。聞かれる値：
   - `APP_ISSUER`・`APP_BASE_URL`：`https://auth-server-demo.onrender.com`（名前が使われていれば Render が後ろに文字を足すので、作った後に本当の URL で直す）
   - `SPA_ORIGIN`・SPA の `VITE_AUTH_ISSUER`：それぞれ相手の URL（`https://auth-server-demo-spa.onrender.com` と、上の `APP_ISSUER`）
   - `DB_URL`：`jdbc:postgresql://<pooler のホスト>:5432/postgres?sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory`（`verify-full` でないと起動しない＝§4）、`DB_USERNAME`：`postgres.<ref>`、`DB_PASSWORD`
   - `JWT_SIGNING_KEY`：2. の PEM。Blueprint の入力欄は1行なので、2. の1行の形で貼るか、空のまま作って、後で認可サーバの Environment の画面で入れる（その画面なら改行ごと貼れる）。空のままだと認可サーバは起動で止まる（SPA は作られる）
4. 作られた2つの URL が 3. で入れた値と違えば、環境変数を直して両方を作り直す（Environment で保存するときに「Save, rebuild, and deploy」。SPA は build のときに値を埋め込むので、作り直さないと変わらない）。**パスキーを登録する前に** URL を確定させる（issuer のホストがパスキーの RP ID になる）
5. §6 の確かめをする

`render.yaml` を変えずに main へマージすると、認可サーバは `src/main`・`pom.xml`・`Dockerfile`・`.mvn`・`mvnw`・`.dockerignore` が変わったときだけ作り直す（docs だけの変更で再起動しない）。作り直すと、ログインのセッションは消える。

## 4. 守り

- **DB の Data API**：Supabase は `public` スキーマの表を Data API（PostgREST）で外に出す。表に RLS が無く Data API が開いていると、公開された anon キーで利用者のパスワードのハッシュ・認可・トークンを読み書きできてしまう（2026-12-28 に起こし直したときに Supabase の診断で見つかった）。壁を2枚にした：
  1. Data API を切る（§3 の 1.。アプリは Data API を使わず、JDBC で直接つなぐ）
  2. 起動のたびに `schema-postgresql.sql` が全部の表の RLS を有効にする。ポリシーは作らないので、anon・authenticated の役割からは1行も見えない。表の持ち主（アプリがつなぐ役割）は RLS を通らない。手元の PostgreSQL 17 で、空の DB からの起動・2回目の起動の両方で通り、読む権限を渡した持ち主でない役割から0行しか見えないことを確かめた（2026-12-28）。表の持ち主がアプリのつなぐ役割と違うと、起動で止まる
- **DB への通信**（v0.3）：DB への通信はインターネットを通る。`sslmode=require` は暗号にするが相手を確かめないので、途中に入った相手に DB のパスワードと利用者のデータを渡しうる。`verify-full` で、相手の証明書が信頼する CA のものか、ホスト名が合うかまで確かめる。CA は Java の信頼する CA の一覧に Supabase のルート CA を足したもの（`DefaultJavaSSLFactory` がそれを使う）。Supabase が公開の CA に替えても、その CA で通る。`verify-full` でない URL では起動しない（`DatabaseTls`）。手元で、TLS を有効にした PostgreSQL 17 と自前の CA で確かめた（2026-12-29）：信頼する CA・ホスト名が合う → 起動する／信頼しない CA → 証明書の確かめで止まる／ホスト名が違う → ホスト名の確かめで止まる／`sslmode=require` → DB につなぐ前に止まる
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
- 登録の画面が入ったら（v0.5＝§10）：スマホで登録 → パスワードでログイン → パスキーを登録 → パスキーでログインして SPA に戻る

## 7. 限界・残り

- 無料枠の認可サーバは 15分アクセスが無いと止まり、次のアクセスで起動に1分ほどかかる。Supabase の無料枠も、使わない日が続くと止まる。人に見せる前に一度開いておく
- 再起動・作り直しで、ログインのセッションは消える（保存していない）。署名鍵を替えると、発行済みのトークンは検証できなくなる（替えるときは、前の鍵の公開鍵を `JWT_PREVIOUS_PUBLIC_KEYS` に並べる＝`docs/SLO.md` §7）
- 登録の画面（→ v0.5 で入れた＝§10。30日ほどで自動で消すのは次の PR）（→ v0.9 で入れた＝§12）
- ログインの失敗の回数の制限（→ v0.7 で入れた＝§11）
- Prometheus での収集と SLO の見直し（`docs/SLO.md` §6・§7.1）。デプロイして実績がたまってから
- `Dockerfile` を CI では作っていない。壊れていれば Render の作り直しが失敗し、前の版が動き続ける（はず。確かめていない＝§9）（→ 起動での失敗では、前の版が動き続けることを確かめた＝§9.1。build の失敗では確かめていない）
- Supabase の pooler が `Supabase Root 2021 CA` で署名した証明書を出すか、そのホスト名で `verify-full` が通るかは、作業用の環境からは確かめられない（ポート 5432 に届かない）。PC からは §9 の 0. で確かめられ、置いた後の起動でも分かる。CA の期限が 180 日を切ると規約 `db/ca-in-image` が当たるので、そのときに Supabase の新しい CA を確かめて差し替える（→ 2026-12-29 に、信頼する CA のどれかで証明書とホスト名を確かめてつながった＝§9.1。どの CA かは確かめていない）
- メモリの上限の和（ヒープ 60%・Metaspace・コードキャッシュ・スレッドのスタック）は 512 MB を超えうる。測ったのは軽い負荷だけ。Render のメモリの表示と再起動の記録を見て、足りなければ Tomcat のスレッド（`SERVER_TOMCAT_THREADS_MAX`）・DB の接続の数（`SPRING_DATASOURCE_HIKARI_MAXIMUM_POOL_SIZE`）・`MaxRAMPercentage` を下げる
- DB はムンバイ、認可サーバはシンガポール。1回のログインで DB を何度も呼ぶので、そのぶん遅い

## 8. 置いてみて分かったこと（2026-12-28〜29）

初めて置いたときの記録。どれも §3 の手順に反映した。

| 起きたこと | 原因 | 手当て |
|---|---|---|
| 認可サーバの URL が `https://auth-server-demo-<4文字>.onrender.com` になった（SPA は名前どおり） | 名前が既に使われていると、Render が後ろに文字を足す | 作った後に本当の URL を見て、`APP_ISSUER`・`APP_BASE_URL`・SPA の `VITE_AUTH_ISSUER` を直す（§3 の 4.） |
| 起動で `FATAL: password authentication failed for user "postgres"` | メモしていた DB のパスワードが古かった。利用者名が違うときは `Tenant or user not found` になるので、このメッセージならパスワード | Supabase の「Connect」の画面の「Reset database password」で作り直して入れた |
| 起動で `no PEM block of type PRIVATE KEY found` | 鍵をメモのアプリから写した。2回目は、クリップボードに入れた後にコマンドの文字をコピーし、鍵が上書きされた | ターミナルから直接写して、すぐ貼る（§3 の 2.）。メッセージに、何が違うか（BEGIN・END の行が無い・ASCII でない文字・base64 でない文字）を添えるようにした（値は出さない。`SigningKeysTest`） |

- 確かめられたこと：Render の上での `docker build`（手元では Maven Central に届かず確かめられなかった）が通った。build は約1分、起動はおよそ1分（Spring の準備に約40秒）。起動の途中の `No open ports detected, continuing to scan...` は、待ち受けを始める前の知らせで、問題ない
- §6 の確かめ（2026-12-29）：anon キーで Data API（`/rest/v1/<表>`）を呼んでも、どの表も中身が返らない（503。1枚目の壁）／`issuer` が `APP_ISSUER` と同じ／`/` のリダイレクト先が `https://…/login`（Render のプロキシのヘッダーを `native` で信じている）／SPA の origin に CORS を許す／SPA に認可サーバの URL が埋め込まれている／`/callback` が 200／管理用ポートは外から届かない／`/actuator/prometheus` は外からはログインの画面に回される／Supabase の8つの表すべてで `rowsecurity = true`／スマホのブラウザで SPA からログインの画面まで開けた
- 前の版の表が残っていた（`users` に内部 ID の列が無い4つの表）。起動のときに足りない表と列を作り、内部 ID を入れた（`InternalUserIdMigration`。表は空だった）
- Supabase の画面：スマホの幅では「Connect」の文字が出ず、プロジェクト名の右のプラグの絵のボタンになる。「Shared pooler」のポート 5432 が Session pooler（IPv4）

## 9. DB の接続を `verify-full` にする（v0.3・2026-12-29）

すでに置いてある認可サーバの `DB_URL` を変える手順。この版から `verify-full` でない URL では起動しないので、**マージの直前に** `DB_URL` を変えておく（作り直しを1回で済ませる）。

前の版の像には Supabase の CA が無い。無料枠は15分使わないと止まり、次のアクセスで起き直すので、保存した後に前の版が起き直すと、新しい `DB_URL` では起動できないことがある（Render が「Save only」の値を起き直しで使うかは、確かめていない。書き手の理解）。だから 1. と 2. の間を空けない。

0. （できれば・PC で）マージの前に、pooler の証明書がこの CA のものでホスト名も合うかを確かめる（OpenSSL 1.1.1 以降。Mac は Homebrew の `openssl`）：`openssl s_client -starttls postgres -connect <pooler のホスト>:5432 -CAfile src/main/docker/supabase-root-2021.crt -verify_hostname <pooler のホスト> -verify_return_error </dev/null`。`Verify return code: 0 (ok)` なら通る
1. Render の `auth-server-demo` → Environment → `DB_URL` の `?sslmode=require` を `?sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory` に替え、**「Save only」**で保存する（今の版は、作り直すまで前の値で動き続ける）
2. この版をマージする。Render が作り直し、新しい `DB_URL` で起動する
3. Live になれば、pooler の証明書を確かめてつながっている。止まれば、ログの `Caused by` を見る：
   - `PKIX path building failed`：pooler の証明書が、信頼する CA のものでない。Supabase の画面の「Download certificate」で今の CA を取り、`src/main/docker/` に足す
   - `verifyPeerName` で止まる：証明書のホスト名が、`DB_URL` のホストと合わない。Supabase の「Connect」の画面に出るホストか確かめる
   - `DB_URL: sslmode must be verify-full`：1. が保存されていないか、書き違い（後ろに `the URL mentions sslmode but the driver does not read it` と、違いそうな所が出る。§9.1）
   - `DB_URL: sslfactory must be …`・`DB_URL: sslhostnameverifier must not be set`：`DB_URL`（か Hikari の設定）に、証明書かホスト名の確かめを飛ばしうる設定がある。外す
   - `DB_URL: the TLS settings of … cannot be checked`：Hikari でない DataSource に替わっている。既定の Hikari に戻す

止まったときの戻し方：`DB_URL` を `?sslmode=require` に戻して「Save only」にする（前の版が起き直しても動く。今の版は `require` では起動しないので、作り直しはしない）。CA か URL を直してから、もう一度 1. から行う。作り直しが失敗しても前に Live だった版が動き続ける、というのも書き手の理解で、確かめていない。（→ 起動での失敗では、前の版が動き続けることを確かめた＝§9.1）

### 9.1 2026-12-29 の切り替えの記録

- 1. を PR を作る前に済ませた（この節を書く前）。マージまでの約20分のあいだに、前の版が起動できなくなることは無かった（その間に止まって起き直したかは分からない）
- マージ後の作り直しは、像は作れたが、起動の `DB_URL: sslmode must be verify-full (it is not set)` で止まった。`?sslmode=require` の `sslmode=require` だけを置き換えて、`postgres??sslmode=…` と `?` が2つになっていた（ドライバは2つ目の `?` を名前の一部として読むので、`?sslmode` という別の設定になる）。**作り直しが失敗しても、前に Live だった版が動き続けた**（外から 200。§9 の「確かめていない」はここで確かめられた。Save only の値を前の版が起き直しで使うかは、まだ確かめていない）
- `?` を1つに直して「Save, rebuild, and deploy」→ Live（`https://<認可サーバ>/.well-known/openid-configuration` が 200・`issuer` が正しい・`/` のリダイレクト先が https）。新しい版は `verify-full` でなければ起動せず、起動のときに表の作成と移行で DB を使う（`spring.sql.init.mode=always`）。だから、**本物の Supabase の pooler と、Java の信頼する CA（`Supabase Root 2021 CA` を足したもの）のどれかで、証明書とホスト名を確かめてつながった**。どの CA で通ったかは確かめていない（§9 の 0. をしていない）
- そこで、URL に `sslmode` と書いてあるのにドライバが読めないとき、何が違いそうか（`?` が2つ・`?` が無い・全角の文字・空白・大文字）をメッセージに添えるようにした（`DatabaseTls.typoHint`・`DatabaseTlsTest`。URL は出さない）

## 10. 誰でも登録できる画面（v0.5・2026-12-29）

§1 の判断（入力は利用者名とパスワードだけ・利用者名が使われていることは画面で分かってよい・守りは回数制限と全体の上限と自動で消す）を形にした。自動で消すのは次の PR。（→ v0.9 で入れた＝§12）

- 画面：`/signup`（ログインの画面に「Create an account」のリンク）。登録したら自動でログインさせず、ログインの画面へ戻す（`/login?signedup`）。RP から来たときの認可の要求はセッションに残り、ログインの後にそのまま続く（`SignupTest`）。実ブラウザでも、SPA から登録してログインし、SPA に戻るまでを通す（`e2e/tests/test-spa.spec.js`。形の違う利用者名をブラウザが送る前に止めることも）
- 利用者名：小文字・数字・`_`・`-` の3〜32文字。大文字を許さない（見た目が同じ別の利用者を作らせない）。36文字の内部 ID の形にもならない。パスワードの決まりは再設定と同じ（`PasswordValidationService`）。よく使われるパスワードは、同梱の一覧と照合して断る（v0.10。ADR 0004）。8〜64文字で、UTF-8 で72バイトまで（日本語なら24文字まで。NIST SP 800-63B の「64文字は許すべき（SHOULD）」を ASCII 以外では下回る。BCrypt の制約からの例外として受け入れる。広げるならハッシュを Argon2 などにする＝保存の形が変わるので、別の判断にする（2周目の指摘 Y4 の案A）。BCrypt はそれを超えると例外を投げ、500 になっていた＝reviewer の指摘 R1。再設定にも効く）
- **追加は INSERT だけ**：JPA の `save` は、既にある利用者名だと上書き（merge）になり、他人のパスワードを書き換えてしまう（乗っ取り）。既にあるかを確かめた後に別の経路で作られても、DB の主キーで断る（`SignupTest`・`SignupRaceTest`）
- 送り元ごとの回数制限（`SignupRateLimiter`）：1時間に10回まで（成功も失敗も数える。`SIGNUP_ATTEMPTS_PER_HOUR`）。パスワードの計算（重い）より前に数える。超えたら 429。IPv6 は先頭の /64 で数える。メモリに持つので再起動で数え直し。覚える送り元は1万まで、あふれたら新しい送り元を断る（開く向きに倒さない）
- 全体の上限：登録の画面から作った利用者（`users.signed_up_at` がある行）が100人に達したら断る（`SIGNUP_MAX_USERS`。403）。ほかの経路の利用者は数えない。数えと追加は1つずつ（1台で動かす前提。台数を増やすと数人超えうる）
- 受け付けるか：`SIGNUP_ENABLED`（既定は true＝このデモは誰でも試せるのが目的）。false なら画面も送信も 404、リンクも出さない
- `users.signed_up_at`（`timestamp with time zone`・NULL を許す）を足した。自動で消すのは、これがある利用者だけにする（開発用のデモ利用者などは消さない）。前からある表には `ALTER TABLE … ADD COLUMN IF NOT EXISTS` で足す（本物の PostgreSQL 17 で、前の形の表から起動して確かめた）
- 限界と戻し方（reviewer の指摘 Y4）：上限は送り元10個×10回で埋められ、自動で消すまで登録の画面は閉じたまま。IPv6 の広い範囲を持つ相手なら、覚える送り元（1万）も埋められ、新しい送り元を1時間断る（どちらも閉じる向き）。戻すときは、Supabase の SQL エディタで `DELETE FROM users WHERE signed_up_at IS NOT NULL`（登録の画面から作った利用者を全部消す）・`SIGNUP_MAX_USERS` を上げる・`SIGNUP_ENABLED=false` で閉じる。断った送信のログ（WARN）は、送り元ごと・窓ごとに1回だけ出す（あふれと上限は1時間に1回）
  - **users を消すだけでは止まらないもの**（2周目の指摘 Y1。案B＝書き足すだけにした。関連の行も消す SQL は、次の PR で自動で消す処理と一緒に作る）（→ v0.9 で、ログイン済みのセッションとアクセストークン以外は消すようにした＝§12）：ログイン済みのセッション（Render でサービスを再起動すると消える。回数の数えも消える）・発行済みのトークンと認可の記録（`oauth2_authorization`。リフレッシュトークンは期限まで使える）・同意・パスキー（`user_entities`・`user_credentials`）・再設定のトークン（利用者名で引くので、15分以内に同じ名前で登録し直した別人に効く。リンクを出すのは dev だけ）。消した直後に再起動すれば、残るのはトークンと行だけになる
- 画面の「約30日で消す」は、次の PR（自動で消す）を30日以内に入れる前提で、今から出している（指摘 Y6 の案A。`signed_up_at` で消すので、今日登録した人にも効く）。次の PR では、利用者と一緒にパスキー（`user_entities`・`user_credentials`）・認可（`oauth2_authorization`・回したリフレッシュトークン）・同意・再設定のトークンも消す。同じ利用者名で登録し直すと内部 ID は新しくなり、`sub` は使い回されない。この2つをテストで固定する（→ v0.9 で入れた＝§12）
- 比べた案：上限で数えるのを全部の利用者にする（デモ利用者も数えて紛らわしい）／作った日時を全部の利用者に入れる（どれが登録の画面から来たか分からず、自動で消す対象を決められない）／回数制限を DB に置く（再起動でも残るが、表と掃除が増える。上限があるので今はメモリで足りる）

### 10.1 置いた後に確かめること（2026-12-29 に確かめた結果は §10.2）

- **送り元のアドレスが Render のプロキシのものになっていないか**：数えるのは Tomcat が決めた送り元（`server.forward-headers-strategy=native` で `X-Forwarded-For` から。ヘッダーを自分では読まない）。Tomcat が信じるプロキシは、既定では内部のアドレス（`10.0.0.0/8`・`172.16.0.0/12`・`192.168.0.0/16`・`100.64.0.0/10` など）だけ。Render のプロキシがこの外なら、全員が1つの送り元として数えられ、**全員で1時間に10回**になる（閉じる向きなので漏れはしないが、使いにくい）
- 確かめる順番：まず `X-Forwarded-For` を付けずに、1台から失敗する送信を11回する。11回目が 429 にならなければ、送り元が接続ごとに変わっている（ポート付きで渡るなど。数え方を直す）。429 なら次へ
- 確かめ方：PC かこの作業用の環境から、わざと失敗する送信（パスワードの確認を違える）を10回してから、スマホで登録する。スマホで登録できれば別々に数えている。429 なら、プロキシのアドレスを `server.tomcat.remoteip.internal-proxies` に足す（再起動で数え直しになる）
- **送り元を偽れないか**（reviewer の指摘 Y1。より悪い形＝回数制限が効かない）：1台から、`X-Forwarded-For: 203.0.113.N` の N を毎回変えて、失敗する送信を11回する。11回目が 429 でなければ、Render が利用者の書いた値を右端に残している（偽れる）。Tomcat が「右から見て、信じるプロキシでない最初のアドレス」を送り元にすること（右端の内部のプロキシは飛ばす）・左に足した偽のアドレスを使わないことは、本物の Tomcat で固定した（`SignupBehindProxyTest`）。アプリはヘッダーを自分では読まない（`SignupTest`）
- `internal-proxies` に足すのは、Render が示すプロキシの範囲だけにする。広く足すと、その範囲から来た値を信じて、偽れるようになる。前段に公開のアドレスを持つ中継があると、同じ中継を通る人どうしが同じ枠に入る（閉じる向き）

### 10.2 Render の前の Cloudflare（v0.6・2026-12-29）

§10.1 を確かめて分かったこと：

- 作業用の環境から、`X-Forwarded-For` を付けずに失敗する送信を12回した。429 にはならなかった（同じ接続で送っても同じ）。続けて `X-Forwarded-For: 203.0.113.N` の N を変えて3回送ると、3回目（通しで15回目）が 429 になった
- ただし、作業用の環境から外へ出るアドレスは要求ごとに変わる（6回で4つ見えた）。12回が4つ以上の出口に分かれれば、どれも10回に届かないので、**この結果だけでは原因を決められない**（reviewer の指摘 Y1）。15回目の 429 も、出口のどれかが11回に届いたと読める。少なくとも、利用者が書いた `X-Forwarded-For` の値では数えていなかった（N を変えても 429 になった）
- 応答のヘッダー（`server: cloudflare`・`cf-ray`）から、Render の前に Cloudflare があることは確かめた。Cloudflare の中継が `X-Forwarded-For` の右端に入ると、Tomcat はそれを信じるプロキシとして知らないので、中継のアドレスで数えることになる。どちらの読み方でも、送り元を Cloudflare が入れる利用者のアドレスから取れば正しく数えられる
- 参考：[Render のフォーラム（送り元のアドレス）](https://community.render.com/t/accessing-client-ips-in-a-node-express-app/36282)・[Cloudflare の要求ヘッダー](https://developers.cloudflare.com/fundamentals/reference/http-request-headers/)。Render の公式の文書には書かれていない

判断（2026-12-29 利用者。案A）：送り元を `CF-Connecting-IP`（Cloudflare が入れる、利用者の本当のアドレス）から取る。

| 案 | よい点 | よくない点 |
|---|---|---|
| **A `CF-Connecting-IP` を使う（採った）** | Tomcat の設定だけ（`server.tomcat.remoteip.remote-ip-header`。アプリのコードは変えない）。Cloudflare の全プランで付く | Cloudflare を通らずにアプリへ届く経路があると偽れる。`onrender.com` は Cloudflare の背後なので、その経路は無いと見ている |
| B Cloudflare のアドレスの範囲を信じるプロキシに足す | `X-Forwarded-For` のまま正しく読める | 範囲の一覧（十数行）を持ち、Cloudflare が変えたら直す手間がある |
| C 今のまま | 手間なし | 回数制限がほぼ効かず、1人で全体の上限を埋められる |

- 設定：`render.yaml` の `CLIENT_IP_HEADER=CF-Connecting-IP` を、`application.properties` が Tomcat に渡す。既定は空で、手元・ほかの置き場所は前と同じ（`native` なら Tomcat の既定の `X-Forwarded-For`）。**既定に値を入れてはいけない**：Spring Boot は、送り元のヘッダーの設定が空でなければ `FORWARD_HEADERS_STRATEGY=none` でも Tomcat にプロキシのヘッダーを信じさせる（reviewer の指摘 R1。`SignupWithoutProxyTest` が「none なら信じない」を本物の Tomcat で見る）
- Tomcat は、信じるプロキシ（内部のアドレス）から来た要求でだけ、このヘッダーを読む。Render のプロキシは内部のアドレスからつなぐ（`X-Forwarded-Proto` が前から効いていることで分かる）
- テスト：`SignupBehindCloudflareTest`（本物の Tomcat。中継のアドレスが毎回変わっても、`CF-Connecting-IP` が同じなら同じ送り元として数える）・`SignupWithoutProxyTest`（`none` なら、利用者が書いたどちらのヘッダーも信じない）。規約 `config/render-env`（`DocsSyncRulesTest`）が、`render.yaml` の `CLIENT_IP_HEADER` と、それを Tomcat に渡す行（既定は空）を見る
- 置いた後に確かめること（作業用の環境は出口のアドレスが変わるので、回数を数える確かめには使えない）：
  - 別々に数えること：スマホ（出口が変わりにくい）から、わざと失敗する送信（パスワードの確認を違える）を11回する。11回目が「Too many attempts」になれば、利用者ごとに数えている。そのあと、作業用の環境から送って 429 でなければ、全員が1つにまとまってもいない
  - 偽れないこと：作業用の環境から、`CF-Connecting-IP: 203.0.113.5`（同じ値）を付けて失敗する送信を11回する。11回目が 429 なら、利用者が書いた値で数えている（偽れる）。429 でなければ、Cloudflare が上書きしている
- `render.yaml` の値が Render に入るのは、サービスを Blueprint（`render.yaml` を読む作り方）で作った場合だけ。画面から作ったサービスでは読まれないので、`CLIENT_IP_HEADER` を画面の Environment に入れる。2026-12-29 に、Render の Environment に `CLIENT_IP_HEADER=CF-Connecting-IP` が入っていることを利用者が確かめた
- 2026-12-29 のスマホでの確かめは、ログインの画面で行ったので、登録の回数制限は確かめられていない（登録の画面の11回は残り）（→ §11 を置いた後に確かめた＝下の行）。このときログインの画面には回数の制限が無いことに気づき、§11 を入れた
- 2026-12-29 に、利用者がスマホから登録の画面で利用者を作れた（DB で、`signed_up_at` のある行が1件あり、有効であることを確かめた。読んだのは利用者名・有効か・登録の日時だけで、パスワードの列は読んでいない。利用者名はここに書かない）
- 2026-12-29（§11 を置いた後）に確かめた結果：
  - 利用者がスマホから登録の画面で失敗を重ね、「Too many attempts」になった（利用者ごとに数えている）
  - その直後に、作業用の環境から送った失敗は 400 だった（全員が1つの送り元にまとまっていない）
  - 作業用の環境から `CF-Connecting-IP` を自分で付けて送ると、Cloudflare が 403（error code 1000）で断り、アプリまで届かなかった（利用者が書いた値で偽れない）

## 11. パスワードのログインの失敗の回数の制限（v0.7・2026-12-29）

判断（2026-12-29 利用者。案A＝登録の画面の制限は残し、次にこれを入れる）：誰でも登録できる入口ができたので、他人の利用者名でパスワードを当て続けられる穴を先にふさぐ。登録の画面の制限は「デモが使えなくなる」ことへの守りで、こちらが乗っ取りへの守り。

数え方（1時間の窓。メモリに持ち、再起動で数え直し）：

| 単位 | 上限（既定） | 設定 | 守るもの |
|---|---|---|---|
| 利用者名と送り元の組 | 10 | `LOGIN_MAX_FAILURES_PER_USER_AND_CLIENT` | 1人の攻撃者が1人のパスワードを当て続ける |
| 送り元 | 30 | `LOGIN_MAX_FAILURES_PER_CLIENT` | 1つの送り元から、利用者名を変えて当て続ける |
| 利用者名 | 100 | `LOGIN_MAX_FAILURES_PER_USER` | 送り元を変えて1人を狙う（NIST SP 800-63B は1つのアカウントへの連続した失敗を100回以下に抑えるよう求める。ここは1時間ごとに数え直すので、それより緩い＝1日に最大2400回。締め出しの害を小さくするため。reviewer の指摘 Y2＝2周目） |

- どれかが上限に達したら、パスワードを確かめる前に `/login?locked`（「Too many failed sign-in attempts. Please try again later.」）へ戻す。正しいパスワードでも断る。断った送信は数えない
- 数えるのは、ログインのフィルタが呼ぶ認証マネージャーの中（`RateLimitedAuthenticationManager`）。ログインのフィルタが受けた要求だけを、フィルタが整えた利用者名（前後の空白を落とした後）で数える。前の形（ログインのフィルタの前に置いた別のフィルタ）は、利用者名の空白の変種（`" frank"`）とパスの書き方（`/%6Cogin`）で数えを逃れられた（reviewer の指摘 R1・R2）
- 確かめる前に失敗として1つ数えておく（予約）。確かめと数えを1つのロックで行うので、同時に送っても上限を超えて確かめない（Y1）。確かめられなかった（DB が落ちているなど）ときは予約を戻す
- 成功したら、その組の数だけ戻す（送り元・利用者名の数は戻さない：当てた後に数を戻して続けられないように）
- 利用者がいない名前も同じに数え、同じに断る（いるかどうかを、断り方で分からせない）
- 送り元は登録の画面と同じ（Tomcat が決めたもの。Render では `CF-Connecting-IP`＝§10.2）
- 比べた案：

| 案 | よい点 | よくない点 |
|---|---|---|
| **3つの単位で数える（採った）** | 1人を狙う・広く当てる、のどちらも止める。利用者名だけの上限を大きくできるので、他人が本人を締め出しにくい | 数える物が3つあり、少し複雑 |
| 利用者名だけで数え、上限で閉じる（アカウントのロック） | 単純 | 他人が失敗を10回重ねるだけで本人を締め出せる |
| 送り元だけで数える | 単純・締め出しが起きない | 送り元を変えれば1人を狙い続けられる。Render の背後で送り元が正しく分かれないと効かない |

- 限界：
  - 同じ回線（会社・携帯の回線の共有のアドレス）の人どうしは、送り元の30回を分け合う（閉じる向き）
  - 他人が送り元を変えながら1人に100回失敗すると、その人は1時間ログインできない（パスキーのログインは止めない）
  - 覚えておく数は単位ごとに1万。あふれたら新しい鍵は数えない（ログインできなくする向きには倒さない。数えている鍵は止めたまま）
  - 覚えておく数があふれる（新しい送り元と使い捨ての利用者名で約1万回失敗する。IPv4 なら約340のアドレス、IPv6 なら /48 が1つあれば足りる）と、窓が明けるまで、新しい送り元から、まだ数えていない利用者名へは上限なしに試せる（reviewer の指摘 Y2。案C＝書いておくだけ。全体の上限で閉じる案は、あふれている間に本人もログインできなくなる）
- パスキーの登録の前の入れ直し（`/reauthenticate`）のパスワードも、同じ仕組みで数える（reviewer の指摘 Y3。案A）。盗んだセッションからパスワードを当て続けて、パスキーを登録させないため。利用者名の単位は内部 ID で、種類（ログイン／入れ直し）を分けて数える（どちらの鍵にも種類の印を付ける。ログインの利用者名に相手の内部 ID＝`sub` を入れて失敗させても、入れ直しは締め出されない＝reviewer 2周目の R2）。送り元はログインと共有する。上限に達したら `/reauthenticate?locked`
- テスト：`LoginRateLimitTest`（組・送り元・利用者名の3つ・断った送信は数えない・成功で組が戻る・いない利用者名も同じ・ヘッダーを変えても同じ送り元・利用者名の空白の変種・入れ直し）・`LoginPathVariantTest`（本物の Tomcat。`/%6Cogin` も同じに数える）・`LoginOutageTest`（DB が落ちていて確かめられなかった送信は数えない）・`LoginAttemptLimiterTest`（予約・成功しても送り元と利用者名のそれまでの失敗は戻さない・種類で分ける）。テストの properties では、文脈を共有するテストどうしで数えが溜まらないよう、上限を大きくしている
- 置いた後に確かめること：スマホから、自分の利用者名でわざと違うパスワードを10回送り、11回目に正しいパスワードで「Too many failed sign-in attempts」になること（1時間はその送り元から、その利用者名でログインできない。別の回線やパスキーではできる）（→ 2026-12-29 に利用者がスマホで確かめ、「Too many failed sign-in attempts」になった）

## 12. 登録から30日で自動で消す（v0.9・2026-12-29）

§10 の画面の約束（「Accounts are deleted after about 30 days」）を形にした。消す範囲は §10 で決めたとおり（ADR 0001）。

- 消す利用者：`users.signed_up_at` があり、登録から30日（`SignupExpiryService.RETENTION`）たった人。開発用のデモ利用者など、登録の画面から作っていない人は消さない
- 一緒に消すもの：
  - 認可の記録（`oauth2_authorization`。`principal_name`＝内部 ID）と、回したリフレッシュトークン（`oauth2_rotated_refresh_token`）
  - 同意（`oauth2_authorization_consent`）
  - パスキー（`user_entities`。`name`＝内部 ID。と `user_credentials`）
  - 再設定のトークン（`password_reset_token`。利用者名で引くので、残すと同じ名前で登録し直した別人に効く）
- 同じ利用者名で登録し直すと、内部 ID は新しくなる（`sub` を使い回さない）
- 1人ずつ1つのトランザクションで消す。消す直前に、利用者名・内部 ID・登録の日時の条件をもう一度確かめる（選んだ後に登録し直された行には触らない）。1人で落ちても、ほかの人は消す。ログには人数だけを出す（利用者名は出さない）
- いつ消すか：アプリの中で、起動の1分後と、その後1時間ごと（`SignupExpirySchedule`。テストでは `app.signup.expiry.enabled=false` で止める）

判断（2026-12-29。エージェントの判断で、戻せる。PR で利用者に見てもらう）：アプリの中で定期に消す。

| 案 | よい点 | よくない点 |
|---|---|---|
| **A アプリの中で、起動の後と1時間ごと（採った）** | 消し方を Java で書き、H2 のテストと変異のカナリアで見張れる。外に鍵を置かない | Render の無料枠は使われないと止まるので、止まっている間は消さない（起き上がった後の最初の回で、まとめて消す） |
| B Supabase の pg_cron | アプリが止まっていても消す | 消し方が SQL の別の場所にあり、テストで流せない。Supabase の画面での設定が増える |
| C GitHub Actions の定期実行から DB に直接つなぐ | アプリが止まっていても消す | 公開のリポジトリの Actions に DB のパスワードを置くことになる |
| D 何もしない（手で消す） | 手間なし | 画面の約束を守れない |

- 持ち主のいない行の掃除（reviewer の指摘 Y1。案B。エージェントの判断で、戻せる。PR で利用者に見てもらう）：同じ回に、`users.id` に持ち主のいない認可の記録・回したリフレッシュトークン・同意・パスキーも消す。認可は `authorization_code` の種類だけを見る（`client_credentials` やデバイスフローのやりかけの認可は `principal_name` が client_id。知らない種類は残す向きに倒す＝2周目の指摘 Y1 の案A）。消した時点でログインしていたセッションはメモリに残り、そのセッションで新しい認可・同意（とリフレッシュトークン）を作れる。その行は利用者の行が無いので、利用者を選ぶ SELECT に当たらず、残り続けていた
  - 比べた案：A セッションで認可するときに内部 ID で利用者を読み直し、いなければセッションを捨てる（無効にした利用者のセッションも一緒にふさがるが、差分が大きく、すべての要求で DB を読む。別の PR にする）／C 限界として書くだけ（画面の約束が、この場合は守られない）
- 限界：
  - 止まっている間は消さないので、30日を過ぎても、次に誰かが開くまで DB に残る。開かれないあいだは、誰もログインできない
  - 消した時点で、すでにログインしているセッション（メモリ）と、発行済みのアクセストークン（JWT・期限まで）はまだ使える。セッションで新しく作った認可・同意とリフレッシュトークンは、次の回（最大1時間後）の掃除まで使える。セッションは再起動か期限で消える（無効にした利用者と同じ扱い＝`docs/harness.md` §7.15）
  - 台数を増やすと、どの台も消そうとする。消す直前に条件を確かめ直すので、二重には消さない
  - 失敗しても、ログに WARN（例外のクラス名だけ）が出るだけで、毎時やり直す。気づくのはログを見たとき
- テスト：
  - `SignupExpiryTest`：30日たった人と結びついた行を消し、30日たっていない人・登録の画面から作っていない人・ほかの人の行は残す。1人分の削除だけで結びついた行が消える。選んだ後に登録し直された行は消さない。持ち主のいない行を掃除し、利用者のものでない種類の認可（`client_credentials`・デバイスフロー）は残す
  - `SignupExpiryFlowTest`：画面から登録した人が、30日たつとログインできなくなり、登録し直すと内部 ID が新しくなる
  - `SignupExpiryScheduleTest`：本番の設定で、1時間ごとに予約される
- PostgreSQL での確かめ（reviewer の指摘 Y2。案A）：テストは H2 で流れるので、2026-12-29 に、手元の PostgreSQL 16 に向けて `SignupExpiryTest` と `SignupExpiryFlowTest` を一度流し、通った（接続先だけ替えた写しを流して消した。写しはコミットしていない）。Supabase は PostgreSQL 17 で、使う SQL（`DELETE`・`IN` の副問い合わせ・`timestamptz` との比べ方）は16と変わらない
- 置いた後に確かめること：
  - Render のログに、起動の1分後に `signup expiry: could not delete` が出ていないこと（消す人がいなければ、ログは出ない）
  - 最初に消えるのは、最初の登録（§10.2・2026-12-29）の30日後で、2027-01-28 ごろ。その後に開いたとき、Render のログに `signup expiry: deleted N account(s)` が出て、`could not delete` が出ていないこと

