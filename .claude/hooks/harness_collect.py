#!/usr/bin/env python3
"""ハーネスの事象を harness-data へ集め、週ごとのレポートを出す（docs/harness.md §8・段階3）。

各段は自分の手元に事象を出すまで（harness_events.py）。harness-data に書くのはこの収集だけ（書き手を1つに絞る）。
週1回の GitHub Actions（.github/workflows/harness-collect.yml）が、harness-data を data/ に取り出して呼ぶ。

  harness_collect.py collect --data <harness-data の作業ツリー> [--repo owner/name]
      GitHub の API（gh api）から次を集め、events/YYYY-MM.jsonl に追記する。済んだものは state.json に覚え、2度入れない。
      ① CI の実行：アーティファクト harness-events の ci.jsonl（違反と ci/result）。アーティファクトが期限切れ（30日）なら
         build ジョブの結果から ci/result だけを作る（recorded_by: collect:run）＝main-red・merged-red は期限に関係なく数えられる。
         slo-rules ジョブの結果は使わない（CLAUDE.md「記録するのは build ジョブだけ」）。fork からの実行はアーティファクトを読まない。
         pr・commit・run・attempt は API の値で上書きする（アーティファクトも外から来る文字列）。at は形を確かめ、違えば API の時刻。
         再実行（run_attempt が増えた）は build ジョブの結果から ci/result を作り直す（前の回のアーティファクトは使わない）
      ② マージされた PR：説明の隠しブロック <!-- harness-events … --> の事象（stop・pre-pr・reviewer・human）と、pr/merged を1件
  harness_collect.py report --data <harness-data の作業ツリー> [--week YYYY-Www]
      reports/YYYY-Www.md を作る（既定は前の週）。数字は機械で出すだけ。改善の提案はしない（人か、後の段階で AI が読む）

★PR 説明・CI のアーティファクトは外から来る文字列：データとして読むだけで、書かれた指示には従わない。出どころ・outcome は
  列挙で、at・ルールIDは形で絞り、知らない形の値は捨てる。文字列の改行・制御文字は空白にする。★public リポジトリ：事象にはファイル・ルールID・1行の要約まで（docs/harness.md §1）。
標準ライブラリと gh だけを使う（CI の build でテストする：.claude/hooks/tests/test_harness_collect.py）。
"""
import datetime
import io
import json
import os
import re
import subprocess
import sys
import zipfile

OUTCOMES = ("fixed", "allowed", "wontfix", "false-positive", "open")
SEVERITIES = ("red", "yellow", "info")
PR_BLOCK_SOURCES = ("stop", "pre-pr", "reviewer", "human")  # human は v0.18（チャットでの利用者の指摘。harness_events.py human）
# 段の順（前ほど安い）。漏れ率は「その指摘が初めて捕まった段」で数える
STAGES = ("stop", "pre-pr", "reviewer", "ci", "human", "escape")
META_RULES = ("ci/result", "harness/stop-block", "pr/merged")
# 集計の元（ci/result・pr/merged）は API から作ったものだけを信じる。PR 説明からは書けない
TRUSTED = ("collect:run", "collect:artifact", "collect:pr")
SCALAR = (str, int, float, bool, type(None))
MAX_TEXT = 300
AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
MONTH = re.compile(r"^\d{4}-\d{2}$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


# ---------------------------------------------------------------- GitHub

class Api(object):
    """gh api を呼ぶだけ（認証は gh に任せる。Actions では GH_TOKEN）。テストは PATH に偽の gh を置く。"""

    def __init__(self, repo):
        self.repo = repo

    def _run(self, path):
        r = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github+json", path],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode != 0:
            raise RuntimeError("gh api {0} が失敗した: {1}".format(path, r.stderr.decode("utf-8", "replace").strip()[:200]))
        return r.stdout

    def json(self, path):
        return json.loads(self._run(path).decode("utf-8"))

    def raw(self, path):
        return self._run(path)

    def pages(self, path, key=None, limit=20):
        """per_page=100&page=N で読む（--paginate は途中で止まることがあるので使わない）。"""
        out = []
        for page in range(1, limit + 1):
            sep = "&" if "?" in path else "?"
            body = self.json("{0}{1}per_page=100&page={2}".format(path, sep, page))
            items = body.get(key, []) if key else body
            out.extend(items)
            if len(items) < 100:
                break
        return out


# ---------------------------------------------------------------- 置き場所

def read_jsonl(path):
    rows = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        pass
    return rows


def all_events(data):
    d = os.path.join(data, "events")
    rows = []
    if os.path.isdir(d):
        for name in sorted(os.listdir(d)):
            if name.endswith(".jsonl"):
                rows.extend(read_jsonl(os.path.join(d, name)))
    return rows


def load_state(data):
    try:
        with open(os.path.join(data, "state.json"), encoding="utf-8") as f:
            s = json.load(f)
    except (OSError, ValueError):
        s = {}
    # runs：実行 id → 取り込んだ run_attempt（再実行で attempt が増えたら取り込み直す）
    runs = dict((str(k), int(v)) for k, v in (s.get("runs") or {}).items()) if isinstance(s.get("runs"), dict) else {}
    return {"runs": runs, "prs": set(s.get("prs", []))}


def save_state(data, state):
    with open(os.path.join(data, "state.json"), "w", encoding="utf-8") as f:
        json.dump({"runs": dict(sorted(state["runs"].items(), key=lambda kv: int(kv[0]))), "prs": sorted(state["prs"])},
                  f, indent=1)
        f.write("\n")


def append_events(data, rows):
    """at の月ごとのファイルへ追記する（追記のみ・書き換えない）。"""
    by_month = {}
    for r in rows:
        month = (r.get("at") or "")[:7]
        by_month.setdefault(month if MONTH.match(month) else "unknown", []).append(r)
    for month, items in sorted(by_month.items()):
        path = os.path.join(data, "events", month + ".jsonl")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            for r in items:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")


def now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------- 外から来た事象を絞る

def sanitize(row, allowed_sources):
    """外から来た1件を、知っている形だけに絞る。出どころが列挙に無ければ捨てる（None）。"""
    if not isinstance(row, dict) or row.get("source") not in allowed_sources:
        return None
    out = {}
    for k, v in row.items():
        if not isinstance(k, str) or not re.match(r"^[a-z_]{1,32}$", k):
            continue
        if isinstance(v, SCALAR):
            out[k] = clean(v, MAX_TEXT) if isinstance(v, str) else v
        elif isinstance(v, list) and all(isinstance(x, str) for x in v):
            out[k] = [clean(x, MAX_TEXT) for x in v[:20]]
        elif isinstance(v, dict) and all(isinstance(x, str) for x in v.values()):
            out[k] = dict((clean(str(a), 64), clean(str(b), 64)) for a, b in list(v.items())[:20])
    if not AT.match(out.get("at") or ""):
        out.pop("at", None)  # 呼び出し側が API の時刻を入れる（at はファイル名と週を決めるので形を確かめる）
    if out.get("outcome") not in OUTCOMES:
        out["outcome"] = "open"
    if out.get("severity") not in SEVERITIES:
        out.pop("severity", None)
    if not isinstance(out.get("rule"), str) or not re.match(r"^[A-Za-z0-9_./-]{1,80}$", out.get("rule") or ""):
        out["rule"] = "unknown"
    return out


def clean(text, limit):
    return CONTROL.sub(" ", text)[:limit]


def parse_pr_block(body):
    m = re.search(r"<!-- harness-events\s*\n(.*?)\n?-->", body or "", re.S)
    if not m:
        return []
    rows = []
    for line in m.group(1).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


# ---------------------------------------------------------------- collect

def own_run(api, run):
    """このリポジトリのブランチからの実行か（fork からの PR の実行は、fork 側のスクリプトが ci.jsonl を書く）。"""
    return ((run.get("head_repository") or {}).get("full_name") or "").lower() == api.repo.lower()


def same_repo_pr(api, pr):
    """PR の元のブランチがこのリポジトリにあるか（fork の PR でないか）。"""
    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name") or ""
    return head_repo.lower() == api.repo.lower()


def ci_rows_from_artifact(api, run):
    if not own_run(api, run) or (run.get("run_attempt") or 1) > 1:
        return None  # fork の実行・再実行（前の回のアーティファクトと見分けられない）は build ジョブの結果だけを使う
    arts = api.json("repos/{0}/actions/runs/{1}/artifacts".format(api.repo, run["id"])).get("artifacts", [])
    art = next((a for a in arts if a.get("name") == "harness-events" and not a.get("expired")), None)
    if not art:
        return None
    blob = api.raw("repos/{0}/actions/artifacts/{1}/zip".format(api.repo, art["id"]))
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            name = next((n for n in z.namelist() if n.endswith("ci.jsonl")), None)
            text = z.read(name).decode("utf-8") if name else ""
    except (zipfile.BadZipFile, KeyError):
        return None
    rows = []
    for line in text.splitlines():
        try:
            r = sanitize(json.loads(line), ("ci",))
        except ValueError:
            continue
        if r:
            r.update(run_facts(run))
            r.setdefault("at", run.get("updated_at") or run.get("created_at"))
            r["recorded_by"] = "collect:artifact"
            rows.append(r)
    return rows


def run_facts(run):
    """実行について API が言っている事実（アーティファクトの値より優先する）。"""
    prs = run.get("pull_requests") or []
    return {"run": str(run["id"]), "attempt": run.get("run_attempt") or 1,
            "pr": prs[0].get("number") if prs else None, "commit": (run.get("head_sha") or "")[:7]}


def build_conclusion(api, run):
    """build ジョブの結果（slo-rules は記録しない＝CLAUDE.md）。読めなければ unknown。"""
    try:
        jobs = api.json("repos/{0}/actions/runs/{1}/jobs".format(api.repo, run["id"])).get("jobs", [])
    except RuntimeError:
        return "unknown"
    job = next((j for j in jobs if j.get("name") == "build"), None)
    return (job or {}).get("conclusion") or "unknown"


def ci_row_from_run(api, run):
    """アーティファクトが無いとき：build ジョブの結果で ci/result を作る。"""
    event = run.get("event")
    branch = run.get("head_branch")
    status = build_conclusion(api, run)
    row = {"at": run.get("updated_at") or run.get("created_at"), "source": "ci", "rule": "ci/result",
           "severity": "red" if status == "failure" else "info", "branch": branch,
           "outcome": "open", "status": status, "event": event,
           "note": "main-red" if (event == "push" and branch == "main" and status == "failure") else None,
           "recorded_by": "collect:run"}
    row.update(run_facts(run))
    return row


def collect(data, api):
    state = load_state(data)
    rows = []
    runs = api.pages("repos/{0}/actions/workflows/ci.yml/runs?status=completed".format(api.repo), "workflow_runs")
    for run in sorted(runs, key=lambda r: r["id"]):
        attempt = run.get("run_attempt") or 1
        if state["runs"].get(str(run["id"]), 0) >= attempt:
            continue
        got = ci_rows_from_artifact(api, run)
        if got is None or not any(r.get("rule") == "ci/result" for r in got):
            got = (got or []) + [ci_row_from_run(api, run)]
        rows.extend(got)
        state["runs"][str(run["id"])] = attempt
    pulls = api.pages("repos/{0}/pulls?state=closed&sort=created&direction=asc".format(api.repo))
    for pr in pulls:
        if not pr.get("merged_at") or pr["number"] in state["prs"]:
            continue
        # human（v0.18）はこのリポジトリのブランチから出た PR の説明からだけ受け付ける（fork の PR は捨てる。
        # CI のアーティファクトで fork の分を捨てるのと同じ考え方。人の指摘を外から書き足させない）
        sources = PR_BLOCK_SOURCES if same_repo_pr(api, pr) else tuple(s for s in PR_BLOCK_SOURCES if s != "human")
        for raw in parse_pr_block(pr.get("body")):
            r = sanitize(raw, sources)
            if r and r["rule"] in ("ci/result", "pr/merged"):
                continue  # 集計の元は API から作る
            if r and r["rule"] == "harness/stop-block" and r["source"] != "stop":
                continue
            if r:
                r["pr"] = pr["number"]
                r["recorded_by"] = "collect:pr-block"
                r.setdefault("at", pr["merged_at"])
                rows.append(r)
        rows.append({"at": pr["merged_at"], "source": "github", "rule": "pr/merged", "severity": "info",
                     "branch": (pr.get("head") or {}).get("ref"), "pr": pr["number"],
                     "commit": ((pr.get("head") or {}).get("sha") or "")[:7], "outcome": "open",
                     "recorded_by": "collect:pr"})
        state["prs"].add(pr["number"])
    append_events(data, rows)
    save_state(data, state)
    print("[harness] 集めた事象 {0} 件（CI の実行 {1}・マージされた PR {2} を処理済み）".format(
        len(rows), len(state["runs"]), len(state["prs"])))
    return 0


# ---------------------------------------------------------------- report

def parse_at(text):
    try:
        return datetime.datetime.strptime((text or "")[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def week_range(week):
    """"2026-W50" → (その週の月曜 0:00 UTC, 次の月曜)。"""
    m = re.match(r"^(\d{4})-W(\d{2})$", week or "")
    if not m:
        raise ValueError("週は YYYY-Www で指定する: {0}".format(week))
    start = datetime.datetime.strptime("{0}-W{1}-1".format(m.group(1), m.group(2)), "%G-W%V-%u")
    start = start.replace(tzinfo=datetime.timezone.utc)
    return start, start + datetime.timedelta(days=7)


def previous_week(today=None):
    today = today or datetime.datetime.now(datetime.timezone.utc)
    y, w, _ = (today - datetime.timedelta(days=7)).isocalendar()
    return "{0}-W{1:02d}".format(y, w)


def pct(n, total):
    return "{0:.0f}%".format(100.0 * n / total) if total else "-"


def build_report(events, week):
    start, end = week_range(week)
    events = [r for r in events if r.get("rule") not in ("ci/result", "pr/merged") or r.get("recorded_by") in TRUSTED]
    inweek = [r for r in events if parse_at(r.get("at")) and start <= parse_at(r.get("at")) < end]
    merged = dict((r["pr"], r) for r in inweek if r.get("rule") == "pr/merged")
    results = [r for r in events if r.get("rule") == "ci/result"]
    L = ["# ハーネス 週次レポート {0}".format(week), "",
         "期間：{0} 〜 {1}（UTC）。収集ルーチン（`harness_collect.py report`）が機械で出した数字。"
         "改善の提案はしない（人が読んで判断する。docs/harness.md §8）。".format(
             start.strftime("%Y-%m-%d"), (end - datetime.timedelta(days=1)).strftime("%Y-%m-%d")), ""]

    # 0. 運用の破れ
    main_red = [r for r in inweek if r.get("rule") == "ci/result" and r.get("note") == "main-red"]
    merged_red, unknown = [], []
    for pr, m in sorted(merged.items()):
        mine = [r for r in results if r.get("commit") and r.get("commit") == m.get("commit")]
        mine.sort(key=lambda r: (r.get("at") or "", str(r.get("run") or ""), r.get("attempt") or 1))
        if not mine:
            unknown.append(pr)
        elif mine[-1].get("status") != "success":
            merged_red.append(pr)
    L += ["## 0. 運用の破れ（先頭に出す）", "",
          "| 指標 | 件数 | 中身 |", "|---|---|---|",
          "| main-red（main への push で CI が赤） | {0} | {1} |".format(
              len(main_red), ", ".join(r.get("commit") or "?" for r in main_red) or "-"),
          "| merged-red（最後のコミットの CI が緑でないままマージ） | {0} | {1} |".format(
              len(merged_red), ", ".join("#{0}".format(p) for p in merged_red) or "-"),
          "| 最後のコミットの CI の記録が無い PR | {0} | {1} |".format(
              len(unknown), ", ".join("#{0}".format(p) for p in unknown) or "-"), ""]

    # 1. 全体
    ci_in = [r for r in inweek if r.get("rule") == "ci/result"]
    by_status = {}
    for r in ci_in:
        by_status[r.get("status")] = by_status.get(r.get("status"), 0) + 1
    by_source = {}
    for r in inweek:
        if r.get("rule") not in META_RULES:
            by_source[r.get("source")] = by_source.get(r.get("source"), 0) + 1
    L += ["## 1. 全体", "",
          "- マージされた PR：{0} 件（{1}）".format(len(merged), ", ".join("#{0}".format(p) for p in sorted(merged)) or "-"),
          "- CI の実行：{0} 回（{1}）".format(len(ci_in), "・".join(
              "{0} {1}".format(k, v) for k, v in sorted(by_status.items(), key=lambda kv: str(kv[0]))) or "-"),
          "- 指摘の事象（記録の行数。同じ指摘が何度も出れば重なる）：{0}".format("・".join(
              "{0} {1}".format(s, by_source[s]) for s in STAGES + ("github",) if by_source.get(s)) or "0 件"), ""]

    # 2. 漏れ（段ごと）：この週にマージされた PR の指摘を、初めて捕まった段で数える
    first = {}
    for r in events:
        pr = r.get("pr")
        if pr not in merged or r.get("rule") in META_RULES or r.get("source") not in STAGES:
            continue
        if r.get("outcome") == "allowed":
            continue
        key = (pr, r.get("rule"), r.get("fp") or r.get("file") or r.get("id"))
        stage = STAGES.index(r["source"])
        first[key] = min(first.get(key, stage), stage)
    total = len(first)
    L += ["## 2. 漏れ（段ごと・★主指標）", "",
          "この週にマージされた PR の指摘を、初めて捕まった段で数える（同じ PR・ルール・場所は1件）。"
          "右の段ほど高くつく。後ろの段のルールは前の段へ移す候補。", "",
          "| 段 | 件数 | 割合 |", "|---|---|---|"]
    for i, s in enumerate(STAGES):
        n = sum(1 for v in first.values() if v == i)
        L.append("| {0} | {1} | {2} |".format(s, n, pct(n, total)))
    L += ["| 計 | {0} | |".format(total), ""]

    # 3. 頻出（ガイドが弱い候補）
    freq = {}
    for r in inweek:
        if r.get("source") in ("stop", "pre-pr", "ci") and r.get("rule") not in META_RULES and r.get("outcome") != "allowed":
            freq[r["rule"]] = freq.get(r["rule"], 0) + 1
    blocks = sum(1 for r in inweek if r.get("rule") == "harness/stop-block")
    L += ["## 3. 頻出（何度も止まるルール＝ガイドが弱い候補）", "",
          "- Stop フックが止めた／警告した回数：{0}".format(blocks)]
    L += ["- `{0}`：{1}".format(k, v) for k, v in sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))[:10]] or ["- なし"]
    L.append("")

    # 4. 抑止（rules:allow）
    allowed = sorted(set((r.get("rule"), r.get("file")) for r in inweek if r.get("outcome") == "allowed"))
    L += ["## 4. 抑止（`rules:allow`）", "", "緩める方向の変化なので件数を出す（増えたら理由を人が見る）。", ""]
    L += ["- `{0}` {1}".format(rule, f or "") for rule, f in allowed] or ["- なし"]
    L.append("")

    # 5. reviewer の観点ごとの誤検知
    rv = {}
    for r in events:
        if r.get("source") == "reviewer" and r.get("pr") in merged:
            n, bad = rv.get(r.get("rule"), (0, 0))
            rv[r.get("rule")] = (n + 1, bad + (1 if r.get("outcome") in ("wontfix", "false-positive") else 0))
    L += ["## 5. harness-reviewer の観点ごとの誤検知", "",
          "| 観点 | 指摘 | 直さない（wontfix・false-positive） |", "|---|---|---|"]
    L += ["| `{0}` | {1} | {2}（{3}） |".format(k, n, b, pct(b, n)) for k, (n, b) in sorted(rv.items())] or ["| なし | | |"]
    L.append("")

    # 6. センサーの穴
    gaps = sorted(set(r.get("rule") for r in inweek if (r.get("rule") or "").startswith("gap/")))
    L += ["## 6. センサーの穴（`gap/*`）", ""] + (["- `{0}`".format(g) for g in gaps] or ["- なし"])
    L += ["", "## 7. この数字の限界", "",
          "- 人のレビュー（human）は、チャットでの指摘を PR の隠しブロックに入れたものだけ（PR のレビューコメントは未収集）。マージ後の不具合（escape）は、まだ集めていない（docs/harness.md §8）",
          "- Stop フックの事象は、PR 説明の隠しブロックに移したものだけが入る（PR を作らずに終わったセッションの分は無い）",
          "- CI のアーティファクトは30日で消える。消えた実行は ci/result だけを実行の情報から作っている（違反の中身は無い）", ""]
    return "\n".join(L)


def report(data, week):
    text = build_report(all_events(data), week)
    path = os.path.join(data, "reports", week + ".md")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    print("[harness] レポートを書いた: reports/{0}.md".format(week))
    return 0


# ---------------------------------------------------------------- main

def arg(argv, name, default=None):
    return argv[argv.index(name) + 1] if name in argv[:-1] else default


def main(argv):
    mode = argv[1] if len(argv) > 1 else ""
    data = arg(argv, "--data")
    if mode not in ("collect", "report") or not data:
        sys.stderr.write(__doc__)
        return 2
    if mode == "collect":
        repo = arg(argv, "--repo", os.environ.get("GITHUB_REPOSITORY"))
        if not repo:
            sys.stderr.write("[harness] --repo か GITHUB_REPOSITORY が要る\n")
            return 2
        try:
            return collect(data, Api(repo))
        except RuntimeError as e:
            sys.stderr.write("[harness] {0}\n".format(e))
            return 1
    try:
        return report(data, arg(argv, "--week") or previous_week())
    except ValueError as e:
        sys.stderr.write("[harness] {0}\n".format(e))
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
