# RFC・OpenID Connect・WebAuthn への適合（要件 → 確かめるもの）

v0.8（2026-12-19。`sub` の行＝docs/harness.md §7.14）← v0.7（2026-12-19。`amr` の行・パスキー（W3C WebAuthn Level 3）の検証の7行＝docs/harness.md §7.11）← v0.6（2026-12-12。公開クライアントの行・ブラウザからの呼び出し（CORS）の行＝docs/test-rp.md §5）← v0.5（2026-12-12。loopback の redirect_uri の例外・RP-Initiated Logout の行・本物のパスワードのログインのテスト＝docs/test-rp.md）← v0.4（2026-12-12。issuer の大文字を拒む＝docs/harness.md §7.10）← v0.3（2026-12-12。issuer を設定で固定＝docs/harness.md §7.9）← v0.2（2026-12-12。未の6件をテストにした＝docs/harness.md §7.8）← v0.1（2026-12-12）。このサーバが守る RFC・OpenID Connect の要件（と、RFC より強くしたこのサーバの方針）と、それを**何で確かめているか**の対応表。
「RFC に沿っているか」を人の記憶やレビューだけに頼らず、表の行ごとにテストか規約（`docs/harness.md` §3.1）を結び付ける。

- 表の「確かめるもの」に書いたテスト（`クラス名#メソッド名`）と規約のルールID は、`RfcConformanceRulesTest` が実在するかを毎回確かめる（テストの名前を変えた・消したのに表が古いまま、を落とす。ルールID `docs/rfc-trace`）
- 要件を足す・扱いを変えるときは、この表に行を足す（消さずに「扱い」を変える）。エンドポイント・トークン・クライアントの設定を変える差分では、`harness-reviewer` が観点 `review/rfc-conformance` で表との食い違いを見る（`docs/harness.md` §3.2）
- 要件の言い回しは要約。正確な文言は各 RFC を見る。RFC が推奨（SHOULD・RECOMMENDED）にとどめているのを、このサーバの方針（`CLAUDE.md`）で必須にしている行は「**方針**：」と分けて書く
- 行は消さない（扱いを変える）。行の数が `RfcConformanceRulesTest` の `MIN_ROWS` と違うと落ちる（減ったら消した行を戻す。足したら `MIN_ROWS` を上げる）

## 扱い

| 扱い | 意味 | 「確かめるもの」に書くこと |
|---|---|---|
| `テスト` | エンドポイントへの要求などの振る舞いで確かめている | テスト（1つ以上）。規約も並べてよい |
| `規約` | 字面のチェック（§3.1）だけで確かめている | ルールID（1つ以上） |
| `未` | 守っているかを確かめていない・守っていない | なぜ未か・次に何をするか（文で） |
| `対象外` | このサーバでは使わない機能の要件 | なぜ対象外か（文で） |

## 対応表

| ID | 出典 | 要件 | 扱い | 確かめるもの |
|---|---|---|---|---|
| `pkce-required` | RFC 9700 §2.1.1・RFC 7636 | 認可コードの要求に `code_challenge` を付ける（RFC 9700 は公開クライアントで必須、機密クライアントでは推奨）。**方針**：機密クライアントも必須 | テスト | `AuthorizationCodeFlowTest#PKCEのcode_challengeが無ければ認可コードを出さない`・`OidcClientRegistrationTest#PKCE必須でリフレッシュトークンを使い回さない`・`oauth/pkce-required` |
| `pkce-s256` | RFC 9700 §2.1.1・RFC 7636 §4.2 | `S256` を使う（RFC 9700 は `S256` を推奨）。**方針**：`plain` は受け付けない | テスト | `AuthorizationCodeFlowTest#PKCEのplainでは認可コードを出さない`・`RfcConformanceTest#ディスカバリの発行者と各エンドポイントは同じ発行者の下にありcodeとS256だけを示す` |
| `pkce-verifier` | RFC 7636 §4.6 | `code_verifier` が無い・合わないなら交換しない | テスト | `AuthorizationCodeFlowTest#code_verifierが無ければ交換しない`・`AuthorizationCodeFlowTest#違うcode_verifierでは交換しない`・`AuthorizationCodeFlowTest#正しいcode_verifierなら交換できる` |
| `public-client` | RFC 9700 §2.1.1・§4.14.2・RFC 6749 §2.1 | 公開クライアント（秘密を持てないブラウザのアプリ）は PKCE が無ければコードを出さず、`code_verifier` が無い・合わないなら交換しない。**方針**：公開クライアントにはリフレッシュトークンを出さない（ローテーションと使い回しの検知＝`refresh-rotation` はクライアントを問わずにあるが、ブラウザの中のリフレッシュトークンは XSS で抜かれると期限まで使える。グラントに書いてもトークンを作る側で出さない＝docs/test-rp.md §5） | テスト | `PublicClientFlowTest#公開クライアントはPKCEが無ければ認可コードを出さない`・`PublicClientFlowTest#公開クライアントは秘密なしにcode_verifierで交換できリフレッシュトークンは出さない`・`PublicClientFlowTest#公開クライアントにはグラントにrefresh_tokenを書いてもリフレッシュトークンを出さない`・`PublicClientFlowTest#公開クライアントはcode_verifierが無いか違えば交換しない`・`OidcClientRegistrationTest#ブラウザだけで動くテスト用RPは秘密を持たない公開クライアントでPKCE必須でリフレッシュトークンを出さない` |
| `cors-browser` | Fetch Standard（CORS）・OAuth 2.0 for Browser-Based Applications（IETF の草案） | **方針**：ブラウザから JavaScript で呼ばれる窓口（ディスカバリ・トークン・userinfo）にだけ、登録した SPA の origin（完全一致）からの呼び出しを許す。Cookie つきの呼び出しは許さず、ほかの窓口とログイン・同意の画面には CORS を付けない | テスト | `BrowserClientCorsTest#SPAのoriginからディスカバリとトークンとuserinfoを呼べる`・`BrowserClientCorsTest#登録していないoriginには許さない`・`BrowserClientCorsTest#SPAが呼ばない窓口とログインや同意の画面には許さない`・`BrowserClientCorsTest#Cookieつきの呼び出しは許さない` |
| `redirect-exact` | RFC 9700 §4.1.3・RFC 6749 §3.1.2・RFC 8252 §7.3 | `redirect_uri` は登録したものと完全一致だけ。違えば転送しない。**例外**：loopback の IP（`127.0.0.1`・`[::1]`）の登録は、ポートだけを問わずに照合する（RFC 8252 §7.3。手元のアプリは空いているポートを使うため） | テスト | `AuthorizationCodeFlowTest#登録の無いredirect_uriへは転送しない`・`AuthorizationCodeFlowTest#loopbackのIPのredirect_uriはポートだけ違っても通しパスやホストが違えば通さない` |
| `redirect-https` | RFC 8252 §7.3・RFC 9700 §4.1 | loopback の転送先は `localhost` でなく IP で書く（RFC 8252 §7.3）。RFC 8252 は独自スキーム（§7.1）も認める。**方針**：登録する `redirect_uri` は https か loopback の IP だけ（ワイルドカード不可） | 規約 | `oauth/redirect-uri-https` |
| `no-implicit` | RFC 9700 §2.1.2 | implicit（`response_type=token`）でトークンを出さない | テスト | `AuthorizationCodeFlowTest#implicitのresponse_type_tokenではトークンを出さない`・`oauth/implicit-password-grant` |
| `auth-state` | RFC 6749 §4.1.2 | 認可コードの応答に、認可要求の `state` をそのまま返す | テスト | `RfcConformanceTest#認可コードの応答には認可要求のstateをそのまま返す` |
| `auth-error-state` | RFC 6749 §4.1.2.1 | 登録済みの `redirect_uri` へ返すエラーにも `state` を付け、コードは出さない | テスト | `RfcConformanceTest#登録済みのredirect_uriへのエラーはstateを付けて返し認可コードを出さない` |
| `auth-iss` | RFC 9207 §2・§3 | 認可の応答（コードもエラーも）に `iss` を付けて、発行者の取り違え（mix-up）を防ぐ。メタデータに `authorization_response_iss_parameter_supported` を示す | テスト | `RfcConformanceTest#認可の応答とエラーには発行者のissを付けメタデータでも示す` |
| `consent` | RFC 6749 §10.2・§4.1.2.1 | 同意が要るクライアントでは、利用者の同意なしにコードを出さない。同意しなければ `access_denied` を返す | テスト | `RfcConformanceTest#同意の前には認可コードを出さず同意したら出す`・`RfcConformanceTest#同意しなければ認可コードを出さずaccess_deniedをstateを付けて返す`・`PasswordLoginAuthorizationTest#パスワードでログインした利用者は同意してトークンを受け取れ保存に資格情報を残さない` |
| `rp-logout` | OpenID Connect RP-Initiated Logout 1.0 §2・§3 | ログアウト後の戻り先（`post_logout_redirect_uri`）は、`id_token_hint` のクライアントに登録したものと完全一致のときだけ転送する（loopback でもポートを問わない例外は無い）。`state` はそのまま返す | テスト | `RfcConformanceTest#ログアウト後の戻り先は登録したものと完全一致のときだけ転送する` |
| `code-once` | RFC 6749 §4.1.2 | 認可コードは一度だけ。二度目が来たら、そのコードで出したトークンも取り消す | テスト | `AuthorizationCodeFlowTest#認可コードは一度しか使えず二度目が来たら出したトークンも無効にする` |
| `code-expiry` | RFC 6749 §4.1.2 | 認可コードの寿命は短くし（最長10分を推奨）、期限切れでは交換しない | テスト | `AuthorizationCodeFlowTest#期限切れの認可コードでは交換しない`・`RfcConformanceTest#認可コードの寿命は10分以内` |
| `code-redirect-match` | RFC 6749 §4.1.3 | トークン要求の `redirect_uri` が認可要求と違えば交換しない | テスト | `AuthorizationCodeFlowTest#トークン要求のredirect_uriが認可要求と違えば交換しない` |
| `code-client-binding` | RFC 6749 §4.1.3 | 別のクライアントに出した認可コードでは交換しない | テスト | `RfcConformanceTest#別のクライアントに出した認可コードでは交換しない` |
| `client-auth` | RFC 6749 §3.2.1・§2.3 | 機密クライアントは認証してから交換する。失敗してもコードを使い切らない | テスト | `AuthorizationCodeFlowTest#クライアントの認証が無いか違えば交換しない` |
| `token-no-store` | RFC 6749 §5.1 | トークン応答に `Cache-Control: no-store`・`Pragma: no-cache` を付ける | テスト | `RfcConformanceTest#トークン応答はキャッシュさせずBearerで返す` |
| `token-error` | RFC 6749 §5.2 | トークンエンドポイントのエラーは JSON の `error`（`invalid_grant` 等）で返す | テスト | `RfcConformanceTest#トークンエンドポイントのエラーはJSONのerrorで返しトークンを出さない` |
| `no-password-grant` | RFC 9700 §2.4 | `password` グラントでトークンを出さない | テスト | `AuthorizationCodeFlowTest#passwordグラントでは出さない`・`oauth/implicit-password-grant` |
| `refresh-rotation` | RFC 9700 §4.14.2 | リフレッシュトークンはローテーションし、使い回しを見つけたら許可を丸ごと失効させる | テスト | `AuthorizationCodeFlowTest#リフレッシュトークンは使い回さず使った古いトークンでは出さない`・`AuthorizationCodeFlowTest#使い回しを見つけたら今有効なトークンも失効させる`・`oauth/refresh-rotation` |
| `refresh-scope` | RFC 6749 §6 | リフレッシュで元の許可より広い scope を出さない | テスト | `AuthorizationCodeFlowTest#リフレッシュで元の許可に無いscopeを求めたら出さない` |
| `id-token-claims` | OpenID Connect Core 1.0 §2・§3.1.3.7 | ID トークンは署名を検証でき、`iss`（発行者）・`aud`（クライアント）・`sub`・`iat`・`exp` を持つ | テスト | `RfcConformanceTest#IDトークンは署名を検証でき発行者と宛先と期限と認可要求のnonceを持つ` |
| `id-token-nonce` | OpenID Connect Core 1.0 §3.1.2.1・§3.1.3.7 | 認可要求の `nonce` をそのまま ID トークンに入れる。無ければ入れない | テスト | `RfcConformanceTest#IDトークンは署名を検証でき発行者と宛先と期限と認可要求のnonceを持つ`・`RfcConformanceTest#認可要求にnonceが無ければIDトークンにnonceを入れない` |
| `id-token-acr` | OpenID Connect Core 1.0 §2 | `acr` は実際に使った認証の方法を表す（パスワード・パスキー） | テスト | `RfcConformanceTest#acrはパスワードでログインしたらパスワードを示す`・`RfcConformanceTest#acrはパスキーでログインしたらパスキーを示す` |
| `sub-stable` | OpenID Connect Core 1.0 §2・§5.7・§8 | `sub` は発行者の中で一意で、ほかの利用者に割り当て直さない（§2）。`sub` と `iss` の組が、RP が頼れる変わらない識別子（§5.7）。**方針**：ランダムな UUID（v4）の内部 ID にし、利用者名（変えられる）は使わない（docs/harness.md §7.14・Q4） | テスト | `InternalUserIdTest#利用者名を変えてもsubは変わらず同意も続く`・`InternalUserIdTest#内部IDはランダムなUUIDで利用者ごとに違う`・`PasswordLoginAuthorizationTest#パスワードでログインした利用者は同意してトークンを受け取れ保存に資格情報を残さない` |
| `id-token-amr` | OpenID Connect Core 1.0 §2・RFC 8176 | `amr` は使った認証の方法を表す。**方針**：パスワードは `["pwd"]`、パスキーは `["pop","user"]`（RFC 8176 §2：`pop`＝鍵を持っていることの証明、`user`＝利用者がいることの確認＝WebAuthn の UP。UV は表さない。同期パスキーかどうかで変わる `hwk`・`swk` は使わない＝docs/harness.md §7.11 Q2）。アプリは `acr` で判定し、`amr` は参考の情報 | テスト | `RfcConformanceTest#amrはパスワードでログインしたらpwdを示す`・`RfcConformanceTest#amrはパスキーでログインしたらpopとuserを示す`・`RfcConformanceTest#パスキーでログインした認可は保存から読み戻せる` |
| `discovery` | OpenID Connect Discovery 1.0 §3・§4.3・RFC 8414 §2・§3 | 設定した issuer の URL で取りに行ったとき、メタデータの `issuer` がそれと一致し、各エンドポイントがその下にあり、出せる応答の種類・PKCE の方法・署名の方式を正しく示す | テスト | `RfcConformanceTest#ディスカバリの発行者と各エンドポイントは同じ発行者の下にありcodeとS256だけを示す` |
| `issuer-fixed` | RFC 8414 §2・§3.3・RFC 9207 §2.4 | RFC 8414 §2：issuer は https で、クエリ・フラグメントなし。RFC 8414 §3.3・RFC 9207 §2.4：クライアントはメタデータの `issuer` と認可の応答の `iss` を単純な文字列比較で照合する。**方針**：issuer は設定で1つに固定し、メタデータ・ID トークン・認可の応答の `iss` を要求の Host・スキームで変えない。利用者情報・パス（末尾の `/` を含む）・大文字のスキームとホストも拒む。**例外**：`app.issuer-allow-http-loopback=true` のときだけ http の loopback を許す（RFC 8414 §2 より緩い）。`dev` とテストの設定ファイルで有効にし、本番の設定ファイルは `false` と書く（環境変数 `APP_ISSUER_ALLOW_HTTP_LOOPBACK` でも有効にできるが、本番では設定しない） | テスト | `RfcConformanceTest#発行者は設定で固定し要求のHostやスキームでは変わらない`・`OidcClientRegistrationTest#issuerが無いか形が違えば起動しない`・`OidcClientRegistrationTest#http_loopbackのissuerは許すと決めたプロファイルでだけ通る`・`OidcClientRegistrationTest#issuerのBeanは形を確かめてから設定する`・`OidcClientRegistrationTest#本番の設定はAPP_ISSUERかAPP_BASE_URLを使いhttpを許さない` |
| `jwks-public` | RFC 7517・OpenID Connect Core 1.0 §10.1 | JWKS には公開鍵だけを出し、署名に使う今の鍵の `kid` を載せる | テスト | `JwksEndpointTest#JWKSに今の鍵のkidが載り秘密鍵の成分は出さない`・`SigningKeysTest#署名には今の鍵だけを使い旧鍵は公開鍵としてJWKSに並べる` |
| `userinfo` | OpenID Connect Core 1.0 §5.3 | userinfo はアクセストークンで認可し（無い・取り消されたトークンには答えない）、`sub` が ID トークンと同じ | テスト | `RfcConformanceTest#userinfoはアクセストークンで答えsubがIDトークンと同じ`・`RfcConformanceTest#userinfoはトークンが無いか取り消されていれば答えない` |
| `revocation` | RFC 7009 §2.1 | 取り消し要求はクライアントを認証し、そのクライアントのトークンだけを取り消す | テスト | `RfcConformanceTest#取り消しはクライアントを認証しそのクライアントのトークンだけを取り消す` |
| `introspection-auth` | RFC 7662 §2.1・§4 | introspection は認証した呼び出し元にだけ答える | テスト | `RfcConformanceTest#introspectionは認証の無い呼び出し元には答えない` |
| `clickjacking` | RFC 6749 §10.13 | ログイン・同意の画面を他のサイトの枠に入れさせない（`X-Frame-Options` 等） | テスト | `RfcConformanceTest#ログイン画面は他のサイトの枠に入れさせない`・`RfcConformanceTest#同意画面は他のサイトの枠に入れさせない`・`web/frame-options-disable` |
| `webauthn-type` | W3C WebAuthn Level 3 §7.1 step 7・§7.2 step 11 | 登録は `clientDataJSON.type` が `webauthn.create`、認証は `webauthn.get` のときだけ受け付ける（登録の応答を認証に使わせない） | テスト | `PasskeyVerificationTest#認証用のtypeの応答では登録しない`・`PasskeyVerificationTest#登録用のtypeの応答ではログインさせない` |
| `webauthn-challenge` | W3C WebAuthn Level 3 §7.1 step 8・§7.2 step 12・§13.4.3 | challenge はサーバが出したものと一致したときだけ受け付け、1回使ったら成否に関係なく使えない。**方針**：期限は5分（オプションの `timeout` と同じ。期限を過ぎたら断る） | テスト | `PasskeyVerificationTest#出していないchallengeの応答では登録しない`・`PasskeyVerificationTest#登録のchallengeは1回しか使えない`・`PasskeyVerificationTest#失敗した登録のchallengeは正しい応答でも使えない`・`PasskeyVerificationTest#期限を過ぎたchallengeでは登録しない`・`PasskeyVerificationTest#出していないchallengeの応答ではログインさせない`・`PasskeyVerificationTest#認証のchallengeは1回しか使えない`・`PasskeyVerificationTest#失敗した認証のchallengeは正しい応答でも使えない`・`PasskeyVerificationTest#期限を過ぎたchallengeではログインさせない`・`PasskeyVerificationTest#期限ちょうどのchallengeならログインできる`・`PasskeyVerificationTest#登録のオプションはattestationを求めず期限を示しUVは必須にしない` |
| `webauthn-origin` | W3C WebAuthn Level 3 §7.1 step 9・§7.2 step 13 | `clientDataJSON.origin` は許した origin（issuer）と一致したときだけ受け付ける | テスト | `PasskeyVerificationTest#許していないoriginの応答では登録しない`・`PasskeyVerificationTest#許していないoriginの応答ではログインさせない`・`WebAuthnRelyingPartyTest#SecurityConfigはRP_IDとoriginを作ったものから渡す` |
| `webauthn-rpid` | W3C WebAuthn Level 3 §7.1 step 13・§7.2 step 15 | `authenticatorData` の rpIdHash は RP ID（issuer のホスト）の SHA-256 と一致したときだけ受け付ける | テスト | `PasskeyVerificationTest#別のRP_IDのハッシュの応答では登録しない`・`PasskeyVerificationTest#別のRP_IDのハッシュの応答ではログインさせない` |
| `webauthn-flags` | W3C WebAuthn Level 3 §7.1 step 14〜15・§7.2 step 16〜17 | UP（利用者がいる）を確かめる。UV は RP が求めたときに確かめる。**方針**：UV は求めない（`preferred`＝Spring の既定。UV の無い認証器も使える＝docs/harness.md §7.11 Q5） | テスト | `PasskeyVerificationTest#UVが立っていない応答でも登録しUVなしとして残す`・`PasskeyVerificationTest#UPが立っていない応答では登録しない`・`PasskeyVerificationTest#UVが立っていない応答でもログインできる`・`PasskeyVerificationTest#UPが立っていない応答ではログインさせない`・`PasskeyVerificationTest#認証のオプションは期限を示しUVは必須にしない`・`deps/cve-2026-47841` |
| `webauthn-signature` | W3C WebAuthn Level 3 §7.2 step 21 | 保存した公開鍵で、`authenticatorData` と `clientDataJSON` のハッシュをつないだものへの署名を確かめる。合わなければログインさせず、署名カウンタも変えない | テスト | `PasskeyVerificationTest#壊れた署名ではログインさせない`・`PasskeyVerificationTest#正しい応答ならログインでき署名カウンタを更新する` |
| `webauthn-backup-flags` | W3C WebAuthn Level 3 §6.1.3・§7.1 step 27 | 登録したときの BE（バックアップできる）・BS（バックアップ済み）を保存する。登録済みのパスキーは次の登録の `excludeCredentials` に入れる。**方針**：attestation は求めない（`none`。認証器の機種で絞らない＝docs/harness.md §7.11 Q3） | テスト | `PasskeyVerificationTest#正しい応答なら登録し公開鍵とBEとBSを保存する`・`PasskeyVerificationTest#登録済みのパスキーは次の登録のオプションのexcludeCredentialsに入る`・`PasskeyRepositoriesTest#パスキーを欠けずに保存して読み戻せる` |
| `par` | RFC 9126 | 認可要求のパラメータを先にサーバへ送る（PAR）。**方針**：使わない（必須ではない。高い保証が要るクライアントを受けるときに見直す）。Spring Authorization Server 1.5 でも窓口を開かず、メタデータにも出さない（docs/harness.md §7.16） | テスト | `RfcConformanceTest#メタデータにDPoPとPARを出さない` |
| `dpop` | RFC 9449 | アクセストークンを送り手の鍵に結び付ける（DPoP）。**方針**：使わない（Bearer のまま。寿命が短いことで受ける＝`docs/harness.md` §7.5 の判断3）。Spring Authorization Server 1.5 は既定で受け付けるので、証明（ヘッダー・引数）を取り除いて Bearer で出し、メタデータからも外す（§7.16） | テスト | `RfcConformanceTest#メタデータにDPoPとPARを出さない`・`RfcConformanceTest#トークンの要求のDPoPヘッダーは無視してBearerで返す`・`RfcConformanceTest#トークンの要求の引数のdpop_proofも無視してBearerで返す` |
