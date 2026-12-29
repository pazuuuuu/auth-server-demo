# 0002 回数制限の送り元を Cloudflare の `CF-Connecting-IP` から取る

## 状態

採用（2026-12-29 利用者。案A。PR #37）

## 背景

- 登録の画面（0001）を Render に置いた後、作業用の環境から失敗する送信を12回しても、429 にならなかった
- 応答のヘッダー（`server: cloudflare`・`cf-ray`）から、Render の前に Cloudflare があることを確かめた。Cloudflare の中継が `X-Forwarded-For` の右端に入ると、Tomcat はそれを信じるプロキシとして知らないので、中継のアドレスで数えることになる
- ただし作業用の環境は、外へ出るアドレスも要求ごとに変わる（6回で4つ見えた）。12回の結果だけでは、原因は決めきれなかった
- アプリは送り元のヘッダーを自分では読まず、Tomcat が決めたもの（`getRemoteAddr()`）を使う決まり（CLAUDE.md）

## 決めたこと

- 送り元を、Cloudflare が入れる `CF-Connecting-IP`（利用者の本当のアドレス）から取る。Tomcat の設定 `server.tomcat.remoteip.remote-ip-header` に、環境変数 `CLIENT_IP_HEADER` を渡す。アプリのコードは変えない
- Render では `CLIENT_IP_HEADER=CF-Connecting-IP`（`render.yaml`）。既定は空（手元・ほかの置き場所は前と同じ）
- **既定に値を入れない**：Spring Boot は、この設定が空でなければ `FORWARD_HEADERS_STRATEGY=none` でも Tomcat にプロキシのヘッダーを信じさせる

## 比べた案

| 案 | よい点 | よくない点 |
|---|---|---|
| **A `CF-Connecting-IP` を使う（採った）** | Tomcat の設定だけ。Cloudflare の全プランで付く。原因がどちらでも正しく数えられる | Cloudflare を通らずにアプリへ届く経路があると偽れる（`onrender.com` は Cloudflare の背後なので、無いと見ている） |
| B Cloudflare のアドレスの範囲を、信じるプロキシに足す | `X-Forwarded-For` のまま正しく読める | 範囲の一覧（十数行）を持ち、Cloudflare が変えたら直す手間がある |
| C 何もしない | 手間なし | 回数制限がほぼ効かず、1人で全体の上限を埋められる |

## 結果

- よくなること：登録とログイン（0003）の回数制限が、利用者ごとに効く
- 悪くなること：Render の前が Cloudflare であることに頼る。置き場所を替えたら、この設定を見直す
- 残る限界：作業用の環境は出口のアドレスが変わるので、回数を数える確かめに使えない（置いた後の確かめはスマホから）

## 確かめ方

- テスト：
  - `SignupBehindCloudflareTest`：本物の Tomcat で、中継のアドレスが毎回変わっても同じ利用者として数える
  - `SignupWithoutProxyTest`：`none` なら、利用者が書いたヘッダーを信じない。直す前の既定で落ちることを確かめた
- 規約 `config/render-env`：`render.yaml` の `CLIENT_IP_HEADER` と、それを Tomcat に渡す行（既定は空）を見る。変異のカナリア2件（`docs/harness.md` §7.27）
- 置いた後（2026-12-29。`docs/deploy.md` §10.2）：
  - Render の Environment に `CLIENT_IP_HEADER=CF-Connecting-IP` が入っていることを、利用者が確かめた
  - スマホが登録の画面で止められた直後でも、作業用の環境からの送信は止められなかった（全員が1つにまとまっていない）
  - `CF-Connecting-IP` を自分で付けて送ると、Cloudflare が 403（error code 1000）で断り、アプリまで届かなかった（偽れない）

## 関連

- `docs/deploy.md` §10.2
- `docs/harness.md` §7.27
- PR #37
