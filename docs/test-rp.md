# テスト用 RP（test-rp/・test-spa/）

v0.2（2026-12-12。v0.1＝サーバー側でトークンを持つ RP `test-rp/`。v0.2 でブラウザだけで動く SPA `test-spa/` を足した＝§5）。認可サーバを**手元のブラウザで RP の側から試す**ための小さなアプリ。機能を直したときに、ログインの一連の流れが動くかを人の目で確かめる場所にもする。本番では動かさない。

## 1. 判断（2026-12-12 利用者）

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| Q1 テスト用 RP の形 | A サーバー側でトークンを持つ RP（Spring Boot の oauth2-client・機密クライアント）／B ブラウザだけで動く SPA（公開クライアント・PKCE）／C oidcdebugger.com を使い続ける | **まず A。ゆくゆく B も足す** | A は実際の RP に多い形で、トークンや秘密がブラウザに出ない（ブラウザ向けアプリでは BFF の考え方が勧められている）。今の `oidc-client`（シークレット＋PKCE）をそのまま使える。A と B の両方があれば、機能を直したときの試し場になる |
| Q2 どこで動かすか | A 手元だけ／B インターネットに公開 | **A** | すぐ始められ、費用がかからない。公開は後から足せる |

実装の判断（戻せる）：

| 問い | 決定 | 理由 |
|---|---|---|
| 置き場所 | `test-rp/` に別の Maven プロジェクト（認可サーバの `pom.xml` はそのまま） | マルチモジュールに組み替えるより変更が小さい。CI の `build` ジョブで `./mvnw -f test-rp/pom.xml verify` を流す |
| 待ち受け | `http://127.0.0.1:9000`（`server.address=127.0.0.1`） | redirect_uri は loopback の IP にする決まり（RFC 8252 §8.3・規約 `oauth/redirect-uri-https`）。認可サーバ（`dev` の issuer は `http://localhost:8080`）とはホストが違うので、cookie（セッション）も混ざらない |
| PKCE | 機密クライアントでも付ける（`OAuth2AuthorizationRequestCustomizers.withPkce()`） | 認可サーバ側が必須にしている（`requireProofKey`・RFC 9700 §2.1.1）。Spring は既定では公開クライアントにしか付けない |
| ログアウト | 認可サーバのログアウト（OIDC RP-Initiated Logout・`/connect/logout`）まで行い、`http://127.0.0.1:9000/` へ戻す | RP だけのログアウトだと、次のログインでパスワードを聞かれず、ログインを試し直せない |
| 画面に出すもの | `/` はログインの入口だけ（ログインしていれば `/me` へ送る）。`/me` に ID トークン・userinfo の claim、アクセストークンの scope と期限、リフレッシュトークンの有無。**トークンの値そのものは出さない** | 試すのに要るのは中身。値を画面に出すと、画面の共有やスクリーンショットで漏れる。アクセストークンは Spring の勧める `@RegisteredOAuth2AuthorizedClient` で受け取る（ログインしていない `/` では使えないので画面を分けた） |
| `/me` を開いたときのリフレッシュ | そのまま（Spring の既定）。期限が近い（既定5分・時計のずれの余裕60秒）と、`/me` を開くたびにリフレッシュトークンで取り直す | リフレッシュとローテーションを手で試す場にもなる（2026-12-12・レビューの指摘 案A）。知っておくこと：2つのタブで同時に開くと、同じリフレッシュトークンが2回送られ、使い回しとして認可ごと失効する（docs/harness.md §7.6）。H2 で動かした認可サーバを再起動すると、次に `/me` を開いたときに一度エラーになり、もう一度開くと再ログインになる |
| 認可サーバの登録 | デモのクライアント `oidc-client` に、ログアウト後の戻り先 `http://127.0.0.1:9000/` だけを足す。redirect_uri は今ある `http://127.0.0.1:8080/login/oauth2/code/oidc-client` で通る | loopback の IP の redirect_uri は、ポートを問わずに照合する（RFC 8252 §7.3。Spring Authorization Server もそうしている。テストで確かめた）。ログアウト後の戻り先は完全一致なので足す。本番の登録に増えるのはこの1つ。クライアントは増やさない（B を足すときに公開クライアントを別に登録する） |
| 規約テスト・Stop フック | `test-rp/` は**見張らない**（`*RulesTest` が読むのは認可サーバの `src/main` だけ）。テストは `/pre-pr` と CI で流す | 本番で動かさない道具なので、当面はテストと reviewer に任せる。秘密の直書きなどを機械で止めたくなったら、規約テストの対象に足す（2026-12-12・レビューの指摘 Y3 案B） |

## 2. 動かし方

1. 認可サーバを `dev` で起動する（README の手順。`DEMO_USER_PASSWORD` を設定するとデモ利用者 `user` ができる）
   - PostgreSQL なしで試すとき（テストの H2 を使う。再起動すると中身は消える）：
     ```bash
     DEMO_USER_PASSWORD=… OIDC_CLIENT_SECRET=… ./mvnw spring-boot:run \
       -Dspring-boot.run.useTestClasspath=true -Dspring-boot.run.profiles=dev \
       "-Dspring-boot.run.arguments=--spring.datasource.url=jdbc:h2:mem:authserver;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH --spring.datasource.username=sa --spring.datasource.password= --spring.datasource.driver-class-name=org.h2.Driver"
     ```
2. テスト用 RP を起動する（認可サーバのディスカバリを起動のときに読むので、認可サーバの後）。シークレットは認可サーバと同じ値
   ```bash
   OIDC_CLIENT_SECRET=… ./mvnw -f test-rp/pom.xml spring-boot:run
   ```
3. ブラウザで **`http://127.0.0.1:9000`** を開く（`localhost:9000` ではない）→「認可サーバでログインする」→ `user` でログイン → 同意 → claim が出る →「ログアウト」で認可サーバからもログアウトし、トップに戻る

認可サーバの issuer を変えたときは `AUTH_ISSUER` で渡す（既定 `http://localhost:8080`）。

## 3. 確かめたこと（v0.1）

- `TestRpTest`（7件。認可サーバは動かさず、クライアントの登録をテストの中で作る）：認可要求に PKCE（S256）・nonce・state を付ける／未ログインならログインの入口だけ／ほかの画面はログインを求める／ログインしていれば `/` から `/me` へ送る／`/me` に claim とアクセストークンの scope を出し、ID トークン・アクセストークンの値は出さない／ログアウトは認可サーバの `/connect/logout` に `id_token_hint` と戻り先を付けて送る／CSRF トークンの無いログアウトは受けない
- 認可サーバの側：`OidcClientRegistrationTest#手元のテスト用RPの戻り先を登録している`、`AuthorizationCodeFlowTest#loopbackのIPのredirect_uriはポートだけ違っても通しパスやホストが違えば通さない`、`RfcConformanceTest#ログアウト後の戻り先は登録したものと完全一致のときだけ転送する`（対応表の `redirect-exact`・`rp-logout`）
- わざと破って確かめた：PKCE を付けない／ログアウトを RP だけにする／認可サーバの登録からログアウト後の戻り先を消す／`JpaUserDetailsService` が自前の `User` を返す／画面にトークンの値を出す（ID トークン・アクセストークン）→ どれも狙ったテストが落ちる
- 実ブラウザ（Playwright・Chromium）で、ログイン → 同意 → claim の表示 → ログアウト（認可サーバからも）→ もう一度ログインするとパスワードを聞かれる、まで通した

### 見つけた不具合：パスワードでログインした利用者がトークンを受け取れなかった

テスト用 RP で初めて本物のパスワードのログインから通したところ、同意を送った時点で 500 になった。

- 原因：ログインした利用者（自前の JPA の entity `com.example.authserver.data.User`）が認可の保存（`oauth2_authorization` の JSON）に入り、読み直すときに「allowlist に無い型」で失敗していた（パスキーの利用者で起きていたもの＝docs/harness.md §7.8 と同じ種類）
- 直し：`JpaUserDetailsService` が Spring の `User` を返すようにした（読める型。ログインの後にパスワードを消すので、保存にパスワードのハッシュも残らない）
- 知っておくこと：`users.password` が NULL の行は、Spring の `User` を作れずに読めない（前は entity のままなので、パスキーのログインなら通った）。今はパスワードの無い利用者を作る経路が無い。パスキーだけの利用者を足すときに、ここを決め直す（レビューの指摘 Y5 案A）
- テストが見逃していた理由：他のテストは `user("…")`（Spring の User）でログインしたことにしていて、DB の利用者を通っていなかった。`PasswordLoginAuthorizationTest` で、フォームのログイン → 同意 → 認可コード → トークン、と保存にハッシュが残らないことを見る（直す前は同じエラーで落ちることを確かめた）

## 4. 残り

- ~~B：ブラウザだけで動く SPA~~ → v0.2 で足した（§5）
- スマホのブラウザから試す：手元の PC だとスリープで止まるので、クラウドに置く（2026-12-12 利用者。SPA を先にした）。置くときに、公開する URL を設定で渡せるようにする（今は `127.0.0.1:9000`・`127.0.0.1:9100` を登録と CORS に書いている）
- 実ブラウザでの通しを CI で自動にする（今は手で Playwright を流した）
- 認可サーバを PostgreSQL なしで動かす手順を短くする（今は上の長いコマンド）

## 5. ブラウザだけで動く SPA（test-spa/）

### 5.1 判断（2026-12-12 利用者）

| 問い | 案 | 決定 | 理由 |
|---|---|---|---|
| Q1 作り方 | A よく使われている OIDC のライブラリ（oidc-client-ts）／B ライブラリなしの素の JavaScript／C React など画面の仕組みも入れる | **A** | 試し場として、世の中の SPA と同じ動きをする「標準的な相手」でサーバーを試せる。B は自前の書き方がサーバーの癖に合わせてしまい、サーバーの不具合に気づけないことがある。C は作り込みすぎ |
| Q2 トークンの置き場所 | A メモリだけ（再読み込みでログインし直し）／B sessionStorage | **A** | XSS でトークンを抜かれにくい（ブラウザで動くアプリの指針＝IETF の草案 OAuth 2.0 for Browser-Based Applications の考え方）。再読み込みしても、認可サーバにログインが残っていればパスワードは聞かれない |

実装の判断（戻せる）：

| 問い | 決定 | 理由 |
|---|---|---|
| 置き場所と道具 | `test-spa/` に Node.js のプロジェクト（Vite で配る・Vitest と jsdom で単体テスト）。依存は `package-lock.json` で固定 | ライブラリを使うので npm が要る。Vite は開発用のサーバーとビルドを1つで持つ。CI の `build` ジョブで `npm ci && npm test && npm run build`（段の名前は `spa`） |
| 待ち受け | `http://127.0.0.1:9100`（`vite.config.js`。ポートが埋まっていたら起動しない） | redirect_uri・ログアウト後の戻り先・CORS の origin と同じ値でないと動かない。loopback の IP にする（§1 と同じ） |
| 認可サーバの登録 | 公開クライアント `spa-client` を別に登録（秘密なし＝`none`・認可コードだけ・PKCE 必須・同意あり・redirect_uri `http://127.0.0.1:9100/callback`・ログアウト後の戻り先 `http://127.0.0.1:9100/`・scope `openid profile`） | 公開クライアントは秘密を持てないので、認可コードを守るのは PKCE だけ（RFC 9700 §2.1.1）。`oidc-client` に混ぜると機密クライアントの守り（秘密）が意味を失う。知っておくこと：登録はコードに書いていて環境で分けないので、本番の認可サーバにも入る（CORS も同じ）。loopback なので、使えるのはその人自身の PC で 9100 番を開いたときだけで、同意の画面にもこのクライアントが出る |
| リフレッシュトークン | 出さない（グラントに `refresh_token` を入れない）。期限が切れたらログインし直す | ブラウザの中のリフレッシュトークンは漏れたら長く使える。Spring Authorization Server は、グラントに入れれば公開クライアントにも出す（わざと入れると `PublicClientFlowTest` が落ちることで確かめた）。なので「入れない」をテストで守る |
| CORS | 認可サーバの、ディスカバリ・トークン・userinfo の窓口にだけ、`http://127.0.0.1:9100` からの呼び出しを許す（完全一致。Cookie つきは許さない。`BrowserClientCors`） | SPA が JavaScript から呼ぶのはこの3つだけ（認可とログアウトは画面の遷移、ID トークンの署名は確かめないので JWKS も呼ばない）。窓口を絞り、ログイン・同意の画面には付けない。トークンの窓口の事前確認（`OPTIONS`）は既定のチェーンに来るので、両方のチェーンに同じ設定を付けた |
| 往復の間の値 | state・nonce・PKCE の code_verifier は sessionStorage（このタブだけ）。戻ってきたらライブラリが消す | ページの遷移をまたぐのでメモリには置けない。ライブラリの既定は localStorage（ほかのタブとも共有・消えにくい）なので差し替えた。トークンの既定は sessionStorage なので、こちらもメモリに差し替えた（どちらもテストで見る） |
| ライブラリが確かめないこと | 認可の応答の `iss`（RFC 9207）と、ID トークンの `iss`・`aud`・`azp`・`exp` を SPA 側で確かめる（`src/checks.js`）。違えばトークンを捨てる。nonce はライブラリが作らないので SPA が作って渡す（照合はライブラリ） | oidc-client-ts は ID トークンの `sub` と `nonce` しか見ない。試し場なので、サーバーが返すべきものを返しているかを落とさずに見る。署名は確かめない（トークンの窓口から TLS で直接受け取る ID トークンは、OpenID Connect Core 1.0 §3.1.3.7 で署名の代わりに TLS の相手で確かめてよい） |
| 画面 | ID トークンの claim・userinfo・アクセストークンの scope と期限・リフレッシュトークンの有無（＝なし）。**トークンの値そのものは出さない**。値は `textContent` で入れる | §1 と同じ。claim に HTML が入っていても要素にならない（XSS の入口にしない） |
| 規約テスト・Stop フック | `test-spa/` も見張らない。テストは `/pre-pr` と CI で流す | §1 の `test-rp/` と同じ理由 |

### 5.2 動かし方

1. 認可サーバを起動する（§2 の 1. と同じ）
2. SPA を起動する
   ```bash
   cd test-spa && npm ci && npm run dev
   ```
3. ブラウザで **`http://127.0.0.1:9100`** を開く →「認可サーバでログインする」→ `user` でログイン → 同意 → claim が出る →「ログアウト」で認可サーバからもログアウトし、トップに戻る

認可サーバの issuer を変えたときは `VITE_AUTH_ISSUER` で渡す（既定 `http://localhost:8080`）。

### 5.3 確かめたこと（v0.2）

- SPA の単体テスト（Vitest・18件）：トークンを sessionStorage にも localStorage にも置かない（メモリには入っている）／作り直すと残らない／認可要求に PKCE（S256）・state・nonce を付け、秘密は送らず、往復の値は sessionStorage にだけ置く／ID トークンの発行者・宛先・期限・sub が違えば受け取らない／認可の応答の iss が無いか違えばコードをトークンに換えない／ID トークンの宛先が違えば受け取ったトークンを捨てる／画面にトークンの値を出さず、claim の HTML を要素にしない
- 認可サーバの側：`OidcClientRegistrationTest#ブラウザだけで動くテスト用RPは秘密を持たない公開クライアントでPKCE必須でリフレッシュトークンを出さない`、`PublicClientFlowTest`（PKCE が無ければコードを出さない／秘密なしに code_verifier で交換でき、リフレッシュトークンは出さない／code_verifier が無いか違えば交換しない）、`BrowserClientCorsTest`（SPA の origin から3つの窓口を呼べる／ほかの origin には許さない／ほかの窓口とログインや同意の画面には許さない／Cookie つきは許さない）。対応表の `public-client`・`cors-browser`
- わざと破って確かめた：SPA ＝トークンの置き場所を既定に戻す／往復の値の置き場所を既定に戻す／認可の応答の iss を見ない／ID トークンの宛先・期限を見ない／宛先が違うときにトークンを捨てない／値を `innerHTML` で入れる／画面にアクセストークンの値を出す。認可サーバ＝既定のチェーンの CORS を外す／origin をワイルドカードにする／Cookie つきを許す／全部の窓口に CORS を付ける／公開クライアントにリフレッシュのグラントを足す → どれも狙ったテストが落ちる
- 実ブラウザ（Playwright・Chromium）で、ログイン → 同意 → claim の表示（`acr` はパスワード・`aud` は `spa-client`・リフレッシュトークンなし）→ ブラウザの保存領域にトークンが無い → 再読み込みでログインの入口に戻る → もう一度ログインするとパスワードを聞かれずに戻る → ログアウト（認可サーバへ `id_token_hint` と戻り先を付けて送る）→ もう一度ログインするとパスワードを聞かれる、まで通した。ブラウザのコンソールにエラーなし
