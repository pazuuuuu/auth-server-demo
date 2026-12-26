#!/usr/bin/env python3
"""変異のカナリア：「この1行をこう壊したら、このテストが落ちるはず」の一覧を流す（docs/harness.md §7.22）。

一覧は .claude/hooks/mutations.json。1件ごとに、ファイルの1か所（find）を replace に置き換え、決めたテストを流し、
元に戻す。テストが落ちれば killed（守りが効いている）、通れば survived（壊しても落ちない＝守りが消えた）。

PIT（変異テストの道具）は、Spring のテストが起動状態を使い回すために、どの変異をどのテストで確かめるかを取り違えた
（docs/harness.md §7.21・§7.22）。ここでは、壊し方とそれを捕まえるテストを人（とエージェント）が決め、毎回そのテストを
本当に流して確かめる。手で壊したときと同じ結果になる代わりに、一覧に無い所は見ない。

  mutation_canaries.py check
      一覧の形と、各 find がそのファイルにちょうど1回あることを確かめる（速い。フックのテストからも呼ぶ）。
  mutation_canaries.py run [--only id1,id2] [--runner maven|spa|e2e]
      壊さずに一度流して通ることを確かめ（基準）、1件ずつ壊して流す。結果を target/harness/mutations.json と、
      GITHUB_STEP_SUMMARY があればそこへ書く。survived・invalid が1件でもあれば exit 1、基準が落ちたら exit 2。
      週1回の .github/workflows/mutation-canaries.yml と、手元での確かめに使う。

テストの流し方（runner）：
  maven  リポジトリの直下で ./mvnw test -Dtest=<tests>。killed は surefire の報告に失敗・エラーがあること。
         コンパイルが通らなければ invalid（壊し方が悪い）。
  spa    test-spa/ で npm test -- <tests>（vitest のファイルの絞り込み）。落ちた（exit が 0 でない）なら killed。
  e2e    e2e/ で npx playwright test <tests>。落ちたなら killed。
         spa・e2e は、壊し方が JavaScript の書き間違いでも「落ちた」になる。壊し方は、動く形で書く。
"""
import json
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LIST = os.path.join(ROOT, ".claude", "hooks", "mutations.json")
RESULT = os.path.join(ROOT, "target", "harness", "mutations.json")
RUNNERS = ("maven", "spa", "e2e")
FIELDS = ("id", "file", "find", "replace", "runner", "tests", "why", "from")
ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")


def load(path=LIST):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def problems(data, root=ROOT):
    """一覧の誤りを、1件1行の文字列で返す（空なら正しい）。"""
    out = []
    if not isinstance(data, dict) or not isinstance(data.get("mutations"), list):
        return ["mutations.json: 先頭は {\"mutations\": [...]} の形にする"]
    seen = set()
    for i, m in enumerate(data["mutations"]):
        where = "mutations[{0}]".format(i)
        if not isinstance(m, dict):
            out.append(where + ": オブジェクトにする")
            continue
        mid = m.get("id")
        if isinstance(mid, str):
            where = mid
        missing = [k for k in FIELDS if not isinstance(m.get(k), str)]
        if missing:
            out.append(where + ": 文字列の項目が無い: " + ", ".join(missing))
            continue
        extra = sorted(set(m) - set(FIELDS))
        if extra:
            out.append(where + ": 知らない項目: " + ", ".join(extra))
        if not ID.match(mid):
            out.append(where + ": id は英小文字・数字・ハイフンにする")
        if mid in seen:
            out.append(where + ": id が重なっている")
        seen.add(mid)
        if m["runner"] not in RUNNERS:
            out.append(where + ": runner は " + "・".join(RUNNERS) + " のどれか")
        for k in ("find", "tests", "why", "from"):
            if not m[k].strip():
                out.append(where + ": " + k + " が空")
        if m["find"] == m["replace"]:
            out.append(where + ": replace が find と同じ（壊していない）")
        path = os.path.join(root, m["file"])
        if os.path.isabs(m["file"]) or ".." in m["file"].split("/"):
            out.append(where + ": file はリポジトリの中の相対パスにする")
            continue
        if not os.path.isfile(path):
            out.append(where + ": file が無い: " + m["file"])
            continue
        with open(path, encoding="utf-8") as f:
            count = f.read().count(m["find"]) if m["find"] else 0
        if count != 1:
            out.append(where + ": find が {0} にちょうど1回ではなく {1} 回ある（コードが変わったなら find を今の行に合わせる。"
                       "守りの行が無くなったなら、その守りが別の所に移ったかを確かめてから一覧を直す）".format(m["file"], count))
    return out


def command(m):
    """変異を確かめるコマンドと、作業ディレクトリ。"""
    if m["runner"] == "maven":
        return ["./mvnw", "-B", "-ntp", "test", "-Dtest=" + m["tests"]], ROOT
    if m["runner"] == "spa":
        return ["npm", "test", "--", *m["tests"].split()], os.path.join(ROOT, "test-spa")
    return ["npx", "playwright", "test", *m["tests"].split()], os.path.join(ROOT, "e2e")


def surefire_failures(root=ROOT):
    """surefire の報告の（テスト数, 失敗＋エラー数）。報告が無ければ (0, 0)。"""
    d = os.path.join(root, "target", "surefire-reports")
    tests = bad = 0
    if not os.path.isdir(d):
        return 0, 0
    for name in os.listdir(d):
        if name.startswith("TEST-") and name.endswith(".xml"):
            r = ET.parse(os.path.join(d, name)).getroot()
            tests += int(r.get("tests", "0"))
            bad += int(r.get("failures", "0")) + int(r.get("errors", "0"))
    return tests, bad


def clear_surefire(root=ROOT):
    d = os.path.join(root, "target", "surefire-reports")
    if os.path.isdir(d):
        for name in os.listdir(d):
            os.remove(os.path.join(d, name))


def judge(m, code, output, reports):
    """1回の実行を killed / survived / invalid に分ける。reports は maven の (テスト数, 失敗＋エラー数)。"""
    if m["runner"] == "maven":
        if "COMPILATION ERROR" in output:
            return "invalid", "コンパイルが通らない（壊し方を、コンパイルが通る形にする）"
        tests, bad = reports
        if code == 0:
            return "survived", "{0} 件のテストがすべて通った".format(tests)
        if tests == 0:
            return "invalid", "テストが流れなかった（tests の指定を確かめる）"
        if bad == 0:
            return "invalid", "テストは通ったがビルドが落ちた"
        return "killed", "{0} 件中 {1} 件が落ちた".format(tests, bad)
    if code == 0:
        return "survived", "テストがすべて通った"
    return "killed", "テストが落ちた（exit {0}）".format(code)


def execute(m, runner=subprocess.run):
    if m["runner"] == "maven":
        clear_surefire()
    cmd, cwd = command(m)
    p = runner(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    reports = surefire_failures() if m["runner"] == "maven" else (0, 0)
    return p.returncode, p.stdout or "", reports


def mutate(m, root=ROOT):
    """壊す。戻すための元の中身を返す。"""
    path = os.path.join(root, m["file"])
    with open(path, encoding="utf-8") as f:
        original = f.read()
    assert original.count(m["find"]) == 1, m["id"]
    with open(path, "w", encoding="utf-8") as f:
        f.write(original.replace(m["find"], m["replace"], 1))
    return original


def restore(m, original, root=ROOT):
    with open(os.path.join(root, m["file"]), "w", encoding="utf-8") as f:
        f.write(original)


def baseline(selected, run=execute):
    """壊さずに、runner ごとに全部のテストを一度流す。落ちたものを返す。"""
    failed = []
    for r in RUNNERS:
        group = [m for m in selected if m["runner"] == r]
        if not group:
            continue
        sep = "," if r == "maven" else " "
        tests = sep.join(dict.fromkeys(t for m in group for t in m["tests"].replace(",", sep).split(sep) if t))
        probe = {"id": "baseline-" + r, "runner": r, "tests": tests}
        code, output, reports = run(probe)
        status, _ = judge(probe, code, output, reports)
        if status != "survived":   # 壊していないので「全部通った」が正しい
            failed.append(r + ": " + tests)
    return failed


def run_all(selected, run=execute, root=ROOT):
    results = []
    for m in selected:
        start = time.time()
        original = mutate(m, root)
        try:
            code, output, reports = run(m)
        finally:
            restore(m, original, root)
        status, detail = judge(m, code, output, reports)
        results.append({"id": m["id"], "status": status, "detail": detail, "runner": m["runner"],
                        "tests": m["tests"], "file": m["file"], "seconds": round(time.time() - start)})
        print("[mutation] {0:<9} {1}（{2}・{3} 秒）".format(status, m["id"], detail, results[-1]["seconds"]), flush=True)
    return results


def summary(results):
    lines = ["## 変異のカナリア", "", "| 結果 | id | テスト | 中身 | 秒 |", "|---|---|---|---|---|"]
    mark = {"killed": "✅ killed", "survived": "❌ survived", "invalid": "⚠️ invalid"}
    for r in results:
        lines.append("| {0} | `{1}` | `{2}` | {3} | {4} |".format(mark[r["status"]], r["id"], r["tests"], r["detail"], r["seconds"]))
    bad = [r for r in results if r["status"] != "killed"]
    lines += ["", "{0} 件中 {1} 件が捕まった。".format(len(results), len(results) - len(bad))]
    if bad:
        lines.append("survived は「壊してもテストが落ちない」＝守りのテストが消えたか弱くなった。テストを直す（一覧の方を消して黙らせない）。"
                     "invalid は壊し方かテストの指定の誤り。docs/harness.md §7.22")
    return "\n".join(lines) + "\n"


def arg(argv, name):
    if name in argv:
        i = argv.index(name)
        if i + 1 < len(argv):
            return argv[i + 1]
    return None


def main(argv):
    if not argv or argv[0] not in ("check", "run"):
        print(__doc__)
        return 2
    data = load()
    errors = problems(data)
    if errors:
        print("[mutation] 一覧の誤り（.claude/hooks/mutations.json）:")
        for e in errors:
            print("  - " + e)
        return 1
    if argv[0] == "check":
        print("[mutation] 一覧 {0} 件は正しい".format(len(data["mutations"])))
        return 0
    selected = data["mutations"]
    only = arg(argv, "--only")
    if only:
        ids = only.split(",")
        selected = [m for m in selected if m["id"] in ids]
    runner = arg(argv, "--runner")
    if runner:
        selected = [m for m in selected if m["runner"] == runner]
    if not selected:
        print("[mutation] 流すものが無い")
        return 2
    failed = baseline(selected)
    if failed:
        print("[mutation] 壊す前のテストが通らない（先にテストを直す）:")
        for f in failed:
            print("  - " + f)
        return 2
    results = run_all(selected)
    os.makedirs(os.path.dirname(RESULT), exist_ok=True)
    with open(RESULT, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=1)
    text = summary(results)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text)
    return 1 if any(r["status"] != "killed" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
