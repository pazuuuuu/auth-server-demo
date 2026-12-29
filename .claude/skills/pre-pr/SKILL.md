---
name: pre-pr
description: auth-server-demo で PR を作る直前に回すチェック。全体の ./mvnw verify（計算系センサー）と harness-reviewer（推論系センサー）を流し、docs の同期を確かめ、PR 説明を CLAUDE.md の形で用意する。「PR を作って」「PR 前のチェック」と言われたとき、コードの PR を作る前に必ず使う。
---

# PR 前のチェック（auth-server-demo）

ハーネスの全体像は `docs/harness.md`。Stop フックはターンごとに**速い**センサー（コンパイル＋`*RulesTest`）だけを流す。PR の前にここで**全部**を流す。

## 1. 計算系センサー（全体）

```bash
./mvnw -B -ntp clean verify
./mvnw -B -ntp -f test-rp/pom.xml clean verify   # 手元のテスト用 RP（docs/test-rp.md）。規約テストと Stop フックの外なので、ここと CI で流す
(cd test-spa && npm ci && npm test && npm run build)   # ブラウザだけで動くテスト用 RP（docs/test-rp.md §5）。同じく規約テストと Stop フックの外
(cd e2e && npm ci && npx playwright install chromium && npx playwright test)   # 実ブラウザでの通し（docs/test-rp.md §6）。8080・9000・9100・18081 を空けておく。20秒ほど
python3 -m unittest discover -s .claude/hooks/tests   # フック（.claude/hooks/）そのもののテスト。数秒。変異のカナリアの一覧が今のコードに合っているかも見る
python3 .claude/hooks/harness_events.py pre-pr   # 落ちて直したものを記録へ（直してやり直すたびに流す）
```

- 規約テスト（`AuthRulesTest`・`CanaryRulesTest`・`RfcConformanceRulesTest`・`DocsSyncRulesTest`）と Spring のテストまで回る（約30秒・Docker 不要・DB は H2）
- 落ちたら直してから次へ。**テストを消す・`@Disabled` にする・`rules:allow` を理由なしで書く、で緑にしない**
- 規約テストの違反は `target/surefire-reports/*RulesTest.txt` に直し方つきで出る
- ルールを足した・変えたなら、`CanaryRulesTest` に「当たるべき見本」と「当たってはいけない見本」を足す（文書の規約＝`RfcConformanceRulesTest`・`DocsSyncRulesTest` は、そのクラスの中に見本を置く）
- フック（`stop_sensors.py`・`harness_events.py`・`mutation_canaries.py`）を変えたなら、`.claude/hooks/tests/` に振る舞いのテストを足す
- **守りの行（認証・認可・トークン・入力の確かめ）を足した・変えた、または「壊しても落ちない」と指摘されて直した**なら、その壊し方を変異のカナリアの一覧 `.claude/hooks/mutations.json` に足す（`find`＝壊す1か所・`replace`＝壊した形・`tests`＝捕まえるテスト。`docs/harness.md` §7.22）。足した分は `python3 .claude/hooks/mutation_canaries.py run --only <id>` で killed になることを見る（長いタイムアウトか背景で流し、終わったら `git status` で壊したまま残っていないかを見る）
- 手で**わざと破って確かめる**ときは、先にコミットするか、ファイルの写しを取ってそこから戻す。`git checkout -- <パス>` で戻さない（まだコミットしていない変更ごと消える。2026-12-28 クラウドに置く PR で、戻す手順が未コミットの `src/main` を消しかけた）
- コードを変えて一覧の `find` が見つからなくなったら（フックのテストが落ちる）、今の行に合わせて直す。守りの行が無くなったなら、守りが別の所に移ったかを確かめてから直す。**一覧から消して黙らせない**

## 2. 推論系センサー

`harness-reviewer` は読み取り専用（Read・Grep・Glob だけ）なので、git の情報を先にファイルで渡す（1. の `clean` の後に作る）：

```bash
R=target/harness/review; rm -rf $R; mkdir -p $R/base
git fetch -q origin main
git diff origin/main...HEAD -- . ':!test-spa/package-lock.json' ':!e2e/package-lock.json' > $R/branch.diff   # ロックファイルは長いだけなので除く（依存は package.json で見る）
git diff HEAD > $R/uncommitted.diff
git status --short > $R/status.txt
git log --format='%h %s' origin/main..HEAD > $R/log.txt
{ git merge-base origin/main HEAD; git rev-parse HEAD; } > $R/refs.txt
```

そのうえでサブエージェントに頼む（プロンプト例：「target/harness/review/ の差分をレビューして。重点は …」）。
報告は丸ごと `target/harness/review/report.md` に保存し、末尾の ```jsonl ブロックを記録へ回す（`.git/harness/events.jsonl` に周回番号つきで残る）：

```bash
python3 .claude/hooks/harness_events.py reviewer target/harness/review/report.md
```

- 🔴 は直して 1. からやり直す
- 🟡 は PR 説明の「判断を仰ぎたい点」に書く（直すなら直す）
- 動かして確かめられる指摘（「起動するとこうなるはず」など）は、直す前に確かめる。当たらなければ、確かめ方と結果を docs に残し、outcome を `false-positive` にする

## 3. docs の同期

- [ ] 規約を足した・変えたなら `docs/harness.md` §3 と `CLAUDE.md` を直した
- [ ] 環境変数を足したなら `.env.example`（名前とダミー値だけ）と README を直した
- [ ] 環境変数・設定の説明に、**起動が止まる条件と、変えたときの影響**（例：ホストを変えると登録済みのパスキーが使えなくなる）を書いた（`.env.example`・README。週次レポートの分析で🔴が4件出ていた形＝`docs/harness.md` §7.21）
- [ ] docs の版を上げたなら、`CLAUDE.md` の版の要約に**その版で変わったこと**を足した（版の数字の一致は規約 `docs/version-sync` が見る。中身は見ない）
- [ ] 判断してもらった内容を `docs/harness.md` か `CLAUDE.md` に残した
- [ ] **ADR**（`docs/adr/`。2026-12-29 利用者の依頼）：
  - 戻せない判断（データの形・公開する API・認証の方式・利用者に見える仕様）を入れたなら、ADR を足し、`docs/adr/README.md` の一覧に行を足した
  - 前の ADR の「決めたこと」（数え方・振る舞い・データの形）を変えたなら、古い ADR を書き換えず、新しい ADR を足して、古い方の状態を「置き換えた（→ NNNN）」にした（一覧も）。既定の値だけを変えたなら、ADR は直さず、ADR が指す docs と設定を直した（`docs/adr/README.md`）
  - ADR で「次の PR で入れる」とした分を入れたなら、元の ADR の「確かめ方」に、その PR とテストを足した
  - テストの名前・docs の節・環境変数・ファイルを変えたなら、それを指している ADR を直した（規約 `docs/adr-sync` が落とす。参照の直しは上書きにあたらない）
  - 置いた後に確かめた結果は、ADR の「確かめ方」に足した

## 3.5 ガイドとセンサーの見直し（毎回。2026-12-19 利用者判断）

改善ループを回すため、PR のたびに**この作業で分かったこと**から、ガイドとセンサーに足す・直すべきものが無いかを確かめる。

- [ ] この作業中に**チャットで利用者に指摘・訂正されたもの**を `harness_events.py human` で記録したか（漏れていたらここで足す。`docs/harness.md` §7.12）。それらも下の「センサーが捕まえなかったもの」に含めて考える
- [ ] 1.・2. で落ちた・指摘されたもののうち、**今のセンサーが捕まえなかった（または偶然捕まえた）もの**は無いか → 字面で判定できるなら `AuthRules`（＋`CanaryRulesTest` の見本。docs どうしの食い違いなら `DocsSyncRulesTest` とその中の見本）、判断が要るなら `harness-reviewer` の観点（§3.2）の候補にする
- [ ] 作業中に**ガイドが古い・足りない・迷った**ところは無いか（`CLAUDE.md`・`docs/`・このスキル・フック）
- [ ] 入れた振る舞いが、**決めてもらった判断か仕様の要件**に結びついているか（自分の解釈で足した制限・仕様が無いか。利用者に見える振る舞いなら判断を仰ぐ）
- [ ] **前の判断・前の振る舞いを変えた**なら、その判断の記録（`docs/harness.md` の判断表・「わざと破って確かめた」・テスト）を**行を切らずに全文で**確かめ、上書きでなく新しい判断として足したか（v0.18 で §8.4 を見落とした）。**`docs/adr/` の ADR も同じ**（その判断の ADR を全文で読み、変えたなら新しい ADR を足す）
- [ ] 「わざと破って確かめた」は、狙ったテストが**走って落ちた**ことを surefire の報告で見たか（`Tests run: 0` でも成功になる。`docs/harness.md` §7.3）
- [ ] docs に書いた判断の**根拠が、このリポジトリの中でたどれる**か（リポジトリに無い決定・資料を引いていないか。v0.19 で外の資料の決定を引いていた）
- [ ] 入れたものが、既存の規約・観点・対応表（`docs/rfc-conformance.md`）の**範囲の外**に出ていないか（観点の説明を広げる必要は無いか）
- [ ] 候補が無ければ「なし」と書く。候補は PR 説明の「ガイドとセンサーの見直し」に、**案・メリット・デメリット・推奨**で並べる。小さく戻せるものはこの PR で入れてよい。判断が要るものは「判断を仰ぎたい点」に書く
- `harness-reviewer` をサブエージェントとして呼べない環境（クラウドのセッションで定義が読み込まれない等）では、汎用のエージェントに `.claude/agents/harness-reviewer.md` を読ませて同じ手順・形式で頼む（読み取り専用・編集しないことを明示する）

## 4. PR

- タイトル・コミットは Conventional Commits（`feat: …`・`fix: …`・`security: …`・`docs: …`・`ci: …`・`test: …`）
- 説明に 1. と 2. の結果（テスト件数・🔴 が 0 件であること・🟡 の一覧）と、3.5 の見直しの結果を書く。ADR を足した・置き換えたなら、その番号も書く（無ければ「ADR：なし（理由）」）
- **「人が聞きそうな前提」**の欄を置く。該当が無ければ「なし」と書く：
  - 運用で変えたくなる値（トークンの寿命・許可するリダイレクト先・上限）と、変えるのに何が要るか
  - 振る舞いの根拠になるテスト名
  - 既存の利用者・クライアント・DB に効く変更（設定の上書き・必須になった環境変数）
- 説明の**最後**に記録の隠しブロックを貼る（reviewer の各項目の扱いを `--outcome` で渡す）：

  ```bash
  python3 .claude/hooks/harness_events.py pr-block --outcome R1=fixed,Y1=wontfix,H1=fixed   # H…＝human（チャットでの指摘）
  ```

- ★**public リポジトリ**：PR 説明・コメント・記録に秘密情報や個人情報を入れない
- 「判断を仰ぎたい点」は1件ごとに **確認する理由** と **案ごとのメリット・デメリット** をセットで書く（CLAUDE.md）
- 作ったら**監視する**（CI・レビューコメント・マージ可否を追い、指摘には対応するか理由を返す）
