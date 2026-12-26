#!/usr/bin/env python3
"""変異のカナリア：「この1行をこう壊したら、このテストが落ちるはず」の一覧を流す（docs/harness.md §7.22）。

一覧は .claude/hooks/mutations.json。1件ごとに、ファイルの1か所（find）を replace に置き換え、決めたテストを流し、
元に戻す。テストが落ちれば killed（守りが効いている）、通れば survived（壊しても落ちない＝守りが消えた）。

PIT（変異テストの道具）は、Spring のテストが起動状態を使い回すために、どの変異をどのテストで確かめるかを取り違えた
（docs/harness.md §7.21・§7.22）。ここでは、壊し方とそれを捕まえるテストを人（とエージェント）が決め、毎回そのテストを
本当に流して確かめる。手で壊したときと同じ結果になる代わりに、一覧に無い所は見ない。

  mutation_canaries.py check
      一覧の形と、各 find がそのファイルにちょうど1回あること、spa・e2e のテストのファイルがあることを確かめる
      （速い。フックのテストからも呼ぶ＝CI と /pre-pr。Stop フックは見ない）。前の実行が壊したまま止まった分が
      残っていれば先に戻す（戻せなければ exit 2）。別の実行が流れている間は何もせず exit 2。
  mutation_canaries.py run [--only id1,id2] [--runner maven|spa|e2e]
      壊さずに一度流して通ることを確かめ（基準）、1件ずつ壊して流す。結果を target/harness/mutations.json と、
      GITHUB_STEP_SUMMARY があればそこへ書く。すべて killed なら exit 0、survived・invalid が1件でもあれば exit 1、
      基準が落ちた・一覧が誤っている・知らない id を指した・前の実行が壊したまま残っている・別の実行が流れているなら exit 2。
      同時に2つは流さない（ロック .git/harness-mutation-lock。持ち主のプロセスが生きていれば、後から来た方が止まる）。
      週1回の .github/workflows/mutation-canaries.yml と、手元での確かめに使う。手元では長いタイムアウトか背景で流す
      （e2e の件は1件で1分近い）。

テストの流し方（runner）：
  maven  リポジトリの直下で ./mvnw test -Dtest=<tests>（カンマ区切り）。killed は surefire の報告に失敗・エラーがあること。
         コンパイルが通らなければ invalid（壊し方が悪い）。テストが流れなければ invalid（指定の誤り）。
  spa    test-spa/ で npm test -- <tests>（空白区切りの、test-spa/ からのファイルのパス）。落ちた（exit が 0 でない）なら killed。
  e2e    e2e/ で npx playwright test <tests>（空白区切りの、e2e/ からのファイルのパス）。落ちたなら killed。
         spa・e2e は、壊し方が JavaScript の書き間違いでも、ファイルの中の別のテストの揺らぎでも「落ちた」になる。
         壊し方は動く形で書き、ファイルは check で実在を確かめる。

途中で止まったとき：壊す前に、元の中身を .git/harness-mutation-in-progress.json に書く（mvn clean で消えない。
git が使えなければ target/ に置くので、そのときは mvn clean で消える）。テストが落ちても、例外・Ctrl-C でも finally で、
SIGTERM・SIGHUP は例外に変えて、元に戻す。壊す・戻す書き込みの間はシグナルを待たせ、書き込みは一時ファイルから
置き換える（途中で止まっても、ファイルは元か壊した形のどちらか）。それでも残っていたら（SIGKILL 等）、次の check・run が、
ファイルがまだ壊した形なら元に戻し、そうでなければ止まって知らせる。テストの1回にはタイムアウト（TIMEOUT 秒）を付け、
時間切れ・中断のときはテストのプロセスをグループごと止める（e2e のサーバが固定のポートに残ると、次の件が偽の killed になる）。
"""
import contextlib
import json
import os
import re
import shutil
import signal
import tempfile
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
TIMEOUT = 300
SIGNALS = (signal.SIGTERM, signal.SIGHUP)
DIRS = {"spa": "test-spa", "e2e": "e2e"}


def load(path=LIST):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def read_text(path):
    with open(path, encoding="utf-8", newline="") as f:   # 改行（CRLF）を変えずに読み書きする
        return f.read()


def write_text(path, text):
    """一時ファイルに書いてから置き換える（途中で止まっても、元か新しい中身のどちらかが残る）。権限は元のまま。"""
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".mutation-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        if os.path.exists(path):
            shutil.copymode(path, tmp)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


@contextlib.contextmanager
def signals_held():
    """この間に来た SIGTERM・SIGHUP は、抜けてから届く（壊す・戻すの書き込みを途中で止めない）。"""
    signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)


def tests_of(m):
    """tests を、runner ごとの区切り（maven はカンマ、spa・e2e は空白）で分けたもの。基準と変異で同じものを使う。"""
    sep = "," if m["runner"] == "maven" else None
    return [t.strip() for t in m["tests"].split(sep) if t.strip()]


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
            continue
        for k in ("find", "tests", "why", "from"):
            if not m[k].strip():
                out.append(where + ": " + k + " が空")
        if m["runner"] in DIRS:
            if "," in m["tests"]:
                out.append(where + ": spa・e2e の tests は空白で区切る（カンマはテストの絞り込みの文字として渡り、"
                           "テストが無いまま落ちて killed に見える）")
            for t in tests_of(m):
                if not os.path.isfile(os.path.join(root, DIRS[m["runner"]], t)):
                    out.append(where + ": tests のファイルが無い: " + DIRS[m["runner"]] + "/" + t
                               + "（無いと、テストが無いまま落ちて killed に見える）")
        if m["find"] == m["replace"]:
            out.append(where + ": replace が find と同じ（壊していない）")
        if os.path.isabs(m["file"]) or ".." in m["file"].split("/"):
            out.append(where + ": file はリポジトリの中の相対パスにする")
            continue
        path = os.path.join(root, m["file"])
        if not os.path.isfile(path):
            out.append(where + ": file が無い: " + m["file"])
            continue
        count = read_text(path).count(m["find"]) if m["find"] else 0
        if count != 1:
            out.append(where + ": find が {0} にちょうど1回ではなく {1} 回ある。まず、前の実行が壊したまま残っていないか"
                       "（git diff）を確かめる。コードが変わったなら find を今の行に合わせる。守りの行が無くなったなら、"
                       "その守りが別の所に移ったかを確かめてから一覧を直す（一覧から消して黙らせない）".format(m["file"], count))
    return out


def command(m):
    """変異を確かめるコマンドと、作業ディレクトリ。"""
    tests = tests_of(m)
    if m["runner"] == "maven":
        return ["./mvnw", "-B", "-ntp", "test", "-Dtest=" + ",".join(tests)], ROOT
    if m["runner"] == "spa":
        return ["npm", "test", "--", *tests], os.path.join(ROOT, "test-spa")
    return ["npx", "playwright", "test", *tests], os.path.join(ROOT, "e2e")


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
    """1回の実行を killed / survived / invalid に分ける。code が None なら時間切れ。reports は maven の (テスト数, 失敗＋エラー数)。"""
    if code is None:
        return "invalid", "{0} 秒で終わらなかった（テストが止まっている。壊し方かテストを確かめる）".format(TIMEOUT)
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


def run_group(cmd, cwd, timeout=None):
    """cmd を新しいプロセスグループで流し、(終了コード, 出力) を返す。時間切れなら終了コードは None。
    時間切れ・中断のときは、孫（playwright の webServer 等）までグループごと止める。"""
    p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out or ""
    except subprocess.TimeoutExpired:
        stop_group(p)
        out, _ = p.communicate()
        return None, out or ""
    except BaseException:
        stop_group(p)
        raise


def group_alive(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def stop_group(p, grace=30, term_grace=10):
    """グループに SIGINT（Ctrl-C と同じ）を送り、グループ全体が終わるまで待つ。playwright は SIGINT で自分の webServer を
    止める（SIGTERM では止めずに終わり、webServer は別のグループにいるので残る＝手元で確かめた）。待っても残れば
    SIGTERM、それでも残れば SIGKILL。"""
    for sig, wait in ((signal.SIGINT, grace), (signal.SIGTERM, term_grace)):
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            return
        end = time.time() + wait
        while time.time() < end:
            if p.poll() is not None and not group_alive(p.pid):
                return
            time.sleep(0.2)
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def execute(m):
    if m["runner"] == "maven":
        clear_surefire()
    cmd, cwd = command(m)
    code, out = run_group(cmd, cwd, TIMEOUT)
    reports = surefire_failures() if m["runner"] == "maven" and code is not None else (0, 0)
    return code, out, reports


# ---- 壊したまま残さない ----

def state_dir(root=ROOT):
    """印とロックの置き場所。mvn clean で消えない .git の下（worktree ごと。無ければ target/harness/）。"""
    try:
        r = subprocess.run(["git", "-C", root, "rev-parse", "--absolute-git-dir"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except OSError:
        pass
    return os.path.join(root, "target", "harness")


def marker_path(root=ROOT):
    return os.path.join(state_dir(root), "harness-mutation-in-progress.json")


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def holder(lock):
    """ロックを持っていて、まだ生きているプロセスの pid。いなければ None。"""
    try:
        pid = int(read_text(lock).strip())
    except (OSError, ValueError):
        return None
    return pid if pid != os.getpid() and alive(pid) else None


def acquire(lock):
    """ロックを取る。別の生きている実行が持っていれば、その pid を返す（取れていない）。取れたら None。"""
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    for _ in range(2):
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            other = holder(lock)
            if other:
                return other
            os.remove(lock)          # 持ち主はもういない（SIGKILL 等）。取り直す
            continue
        with os.fdopen(fd, "w") as f:
            f.write(str(os.getpid()))
        return None
    return -1


def mutate(m, root=ROOT, marker=None):
    """壊す。戻すための元の中身を返す。壊す前に、元の中身を印として書く。"""
    path = os.path.join(root, m["file"])
    original = read_text(path)
    assert original.count(m["find"]) == 1, m["id"]
    mutated = original.replace(m["find"], m["replace"], 1)
    marker = marker or marker_path(root)
    os.makedirs(os.path.dirname(marker), exist_ok=True)
    write_text(marker, json.dumps({"id": m["id"], "file": m["file"], "original": original, "mutated": mutated},
                                  ensure_ascii=False))
    write_text(path, mutated)
    return original


def restore(m, original, root=ROOT, marker=None):
    write_text(os.path.join(root, m["file"]), original)
    marker = marker or marker_path(root)
    if os.path.exists(marker):
        os.remove(marker)


def recover(root=ROOT, marker=None):
    """前の実行が壊したまま止まっていれば、戻す。(戻したか, 戻せなかったときの知らせ) を返す。"""
    marker = marker or marker_path(root)
    if not os.path.exists(marker):
        return False, None
    try:
        left = json.loads(read_text(marker))
        path = os.path.join(root, left["file"])
        now = read_text(path)
    except (OSError, ValueError, KeyError) as e:
        return False, "途中の印（{0}）が読めない: {1}。git diff で壊したまま残っていないかを確かめ、印を消す".format(marker, e)
    if now == left["mutated"]:
        write_text(path, left["original"])
        os.remove(marker)
        return True, None
    if now == left["original"]:
        os.remove(marker)
        return False, None
    return False, ("前の実行（{0}）が {1} を壊したまま止まったが、その後ファイルが変わっていて戻せない。git diff で、"
                   "壊した形（replace）が残っていないかを確かめてから、印（{2}）を消す".format(left["id"], left["file"], marker))


class Stopped(Exception):
    pass


def on_signal(signum, frame):
    raise Stopped("signal {0}".format(signum))


def baseline(selected, run=execute):
    """壊さずに、runner ごとに全部のテストを一度流す。落ちたものを返す。"""
    failed = []
    for r in RUNNERS:
        group = [m for m in selected if m["runner"] == r]
        if not group:
            continue
        tests = list(dict.fromkeys(t for m in group for t in tests_of(m)))
        probe = {"id": "baseline-" + r, "runner": r, "tests": ("," if r == "maven" else " ").join(tests)}
        code, output, reports = run(probe)
        status, detail = judge(probe, code, output, reports)
        if status != "survived":   # 壊していないので「全部通った」が正しい
            failed.append(r + ": " + probe["tests"] + "（" + detail + "）")
    return failed


def run_all(selected, run=execute, root=ROOT, marker=None, result=None):
    results = []
    for m in selected:
        start = time.time()
        original = None
        try:
            with signals_held():
                original = mutate(m, root, marker)
            code, output, reports = run(m)
        finally:
            if original is not None:
                with signals_held():
                    restore(m, original, root, marker)
        status, detail = judge(m, code, output, reports)
        results.append({"id": m["id"], "status": status, "detail": detail, "runner": m["runner"],
                        "tests": m["tests"], "file": m["file"], "seconds": round(time.time() - start)})
        print("[mutation] {0:<9} {1}（{2}・{3} 秒）".format(status, m["id"], detail, results[-1]["seconds"]), flush=True)
        if result:   # 1件ごとに書く（途中で切れても、そこまでの結果が残る）
            os.makedirs(os.path.dirname(result), exist_ok=True)
            with open(result, "w", encoding="utf-8") as f:
                json.dump(results, f, ensure_ascii=False, indent=1)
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


def main(argv, run=execute, data=None, root=ROOT, marker=None, result=RESULT, env=None, lock=None):
    env = os.environ if env is None else env
    if not argv or argv[0] not in ("check", "run"):
        print(__doc__)
        return 2
    lock = lock or os.path.join(state_dir(root), "harness-mutation-lock")
    other = acquire(lock)
    if other:
        print("[mutation] 別の実行（pid {0}）が流れている。終わってから流す（同時に流すと、壊した形を取り違える）".format(other))
        return 2
    try:
        return locked(argv, run, data, root, marker, result, env)
    finally:
        if os.path.exists(lock) and read_text(lock).strip() == str(os.getpid()):
            os.remove(lock)


def locked(argv, run, data, root, marker, result, env):
    restored, stuck = recover(root, marker)
    if restored:
        print("[mutation] 前の実行が壊したまま止まっていたファイルを元に戻した")
    if stuck:
        print("[mutation] " + stuck)
        return 2
    data = load() if data is None else data
    errors = problems(data, root)
    if errors:
        print("[mutation] 一覧の誤り（.claude/hooks/mutations.json）:")
        for e in errors:
            print("  - " + e)
        return 2 if argv[0] == "run" else 1
    if argv[0] == "check":
        print("[mutation] 一覧 {0} 件は正しい".format(len(data["mutations"])))
        return 0
    selected = data["mutations"]
    only = arg(argv, "--only")
    if only:
        ids = [i.strip() for i in only.split(",") if i.strip()]
        unknown = [i for i in ids if i not in {m["id"] for m in selected}]
        if unknown:
            print("[mutation] 一覧に無い id: " + ", ".join(unknown))
            return 2
        selected = [m for m in selected if m["id"] in ids]
    runner = arg(argv, "--runner")
    if runner:
        selected = [m for m in selected if m["runner"] == runner]
    if not selected:
        print("[mutation] 流すものが無い")
        return 2
    failed = baseline(selected, run)
    if failed:
        print("[mutation] 壊す前のテストが通らない（先にテストを直す）:")
        for f in failed:
            print("  - " + f)
        return 2
    previous = {s: signal.signal(s, on_signal) for s in SIGNALS}
    try:
        results = run_all(selected, run, root, marker, result)
    finally:
        for s, h in previous.items():
            signal.signal(s, h)
    text = summary(results)
    print(text)
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text)
    return 1 if any(r["status"] != "killed" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
