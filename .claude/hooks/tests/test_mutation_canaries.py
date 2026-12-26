"""mutation_canaries.py（変異のカナリア）のテスト。docs/harness.md §7.22。

守ること：一覧の誤り（find が無い・2回ある・壊していない・知らない runner）を見逃さない／テストが通ったら survived、
落ちたら killed、コンパイルが通らない・テストが流れないなら invalid と分ける／壊したファイルは、テストが落ちても例外でも
必ず元に戻す（SIGTERM・SIGHUP でも。止まったまま残れば次の実行が戻す）／同時に2つ流さない（ロック）／時間切れでは孫のプロセスまで止める／終了コード（killed だけ 0・survived と invalid 1・
基準の失敗と知らない id 2）／spa・e2e のテストの指定の誤りを check で捕まえる／本物の一覧（.claude/hooks/mutations.json）は今のコードに合っている。
（ここだけは中の関数を呼ぶ：本物の ./mvnw を変異ごとに流すと遅いので、流す所を差し替える）
"""
import os
import json
import shutil
import subprocess
import signal
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mutation_canaries as mc  # noqa: E402


def entry(**kw):
    m = {"id": "guard", "file": "A.java", "find": "if (ok) {", "replace": "if (true) {", "runner": "maven",
         "tests": "ATest", "why": "守り", "from": "PR #1"}
    m.update(kw)
    return m


class MutationCanariesTest(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        with open(os.path.join(self.root, "A.java"), "w", encoding="utf-8") as f:
            f.write("class A {\n    void a() {\n        if (ok) {\n        }\n    }\n}\n")
        os.makedirs(os.path.join(self.root, "test-spa", "test"))
        with open(os.path.join(self.root, "test-spa", "test", "a.test.js"), "w", encoding="utf-8") as f:
            f.write("test\n")
        self.marker = os.path.join(self.root, "in-progress.json")
        self.lock = os.path.join(self.root, "lock")
        self.result = os.path.join(self.root, "out", "result.json")

    def problems(self, *mutations):
        return mc.problems({"mutations": list(mutations)}, self.root)

    def read(self):
        with open(os.path.join(self.root, "A.java"), encoding="utf-8") as f:
            return f.read()

    def test_正しい一覧には誤りが無い(self):
        self.assertEqual(self.problems(entry()), [])

    def test_findが無いか2回あれば誤り(self):
        self.assertIn("0 回", self.problems(entry(find="if (ng) {"))[0])
        self.assertIn("2 回", self.problems(entry(find="    }\n"))[0])

    def test_壊していない_項目が足りない_知らないrunner_idの重なりは誤り(self):
        self.assertIn("壊していない", self.problems(entry(replace="if (ok) {"))[0])
        self.assertIn("tests", self.problems(entry(tests=None))[0])
        self.assertIn("runner", self.problems(entry(runner="gradle"))[0])
        self.assertIn("重なって", self.problems(entry(), entry())[0])
        self.assertIn("知らない項目", self.problems(dict(entry(), extra="x"))[0])
        self.assertIn("空", self.problems(entry(tests=" "))[0])

    def test_ファイルが無いかリポジトリの外を指せば誤り(self):
        self.assertIn("無い", self.problems(entry(file="B.java"))[0])
        self.assertIn("相対パス", self.problems(entry(file="../A.java"))[0])

    def test_結果を分ける(self):
        m = entry()
        self.assertEqual(mc.judge(m, 0, "", (5, 0))[0], "survived")
        self.assertEqual(mc.judge(m, 1, "", (5, 2))[0], "killed")
        status, detail = mc.judge(m, 1, "[ERROR] COMPILATION ERROR", (0, 0))
        self.assertEqual((status, "コンパイル" in detail), ("invalid", True))   # 壊し方の誤りと分かる文言にする
        self.assertEqual(mc.judge(m, 1, "No tests were executed", (0, 0))[0], "invalid")
        self.assertEqual(mc.judge(m, 1, "", (5, 0))[0], "invalid")   # テストは通ったのにビルドが落ちた
        spa = entry(runner="spa")
        self.assertEqual(mc.judge(spa, 0, "", (0, 0))[0], "survived")
        self.assertEqual(mc.judge(spa, 1, "", (0, 0))[0], "killed")

    def test_壊して流し_必ず元に戻す(self):
        before = self.read()
        seen = []

        def fake(m):
            seen.append(self.read())
            return 1, "", (3, 1)

        results = mc.run_all([entry()], fake, self.root, self.marker)
        self.assertIn("if (true) {", seen[0])
        self.assertEqual(self.read(), before)
        self.assertEqual(results[0]["status"], "killed")

        def boom(m):
            raise RuntimeError("流せない")

        with self.assertRaises(RuntimeError):
            mc.run_all([entry()], boom, self.root, self.marker)
        self.assertEqual(self.read(), before)
        self.assertFalse(os.path.exists(self.marker))

    def test_基準は壊さずにrunnerごとに1回流し_落ちたものを返す(self):
        calls = []

        def fake(m):
            calls.append((m["runner"], m["tests"]))
            return (1, "", (2, 1)) if m["runner"] == "spa" else (0, "", (4, 0))

        failed = mc.baseline([entry(tests="ATest"), entry(id="b", tests="BTest,ATest"), entry(id="c", runner="spa", tests="t/a.js t/b.js")], fake)
        self.assertEqual(calls, [("maven", "ATest,BTest"), ("spa", "t/a.js t/b.js")])
        self.assertEqual(len(failed), 1)
        self.assertTrue(failed[0].startswith("spa: t/a.js t/b.js"))

    def test_まとめはsurvivedとinvalidを目立たせる(self):
        text = mc.summary([{"id": "a", "status": "killed", "detail": "x", "tests": "T", "seconds": 1},
                           {"id": "b", "status": "survived", "detail": "y", "tests": "T", "seconds": 2}])
        self.assertIn("❌ survived", text)
        self.assertIn("2 件中 1 件が捕まった", text)
        self.assertIn("一覧の方を消して黙らせない", text)

    def test_spaとe2eのテストの指定の誤りは誤り(self):
        self.assertEqual(self.problems(entry(runner="spa", tests="test/a.test.js")), [])
        self.assertIn("空白で区切る", self.problems(entry(runner="spa", tests="test/a.test.js,test/a.test.js"))[0])
        self.assertIn("ファイルが無い", self.problems(entry(runner="spa", tests="test/a.test.js test/b.test.js"))[0])
        self.assertEqual(mc.tests_of(entry(runner="spa", tests=" test/a.js  test/b.js ")), ["test/a.js", "test/b.js"])
        self.assertEqual(mc.tests_of(entry(tests="ATest, BTest")), ["ATest", "BTest"])

    def test_時間切れはinvalid(self):
        self.assertEqual(mc.judge(entry(), None, "", (0, 0))[0], "invalid")

    def test_改行を変えずに戻す(self):
        path = os.path.join(self.root, "A.java")
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write("class A {\r\n        if (ok) {\r\n}\r\n")
        mc.run_all([entry()], lambda m: (1, "", (1, 1)), self.root, self.marker)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"class A {\r\n        if (ok) {\r\n}\r\n")

    def main(self, argv, run, mutations=None):
        summary = os.path.join(self.root, "summary.md")
        code = mc.main(argv, run, {"mutations": mutations or [entry()]}, self.root, self.marker, self.result,
                       {"GITHUB_STEP_SUMMARY": summary}, self.lock)
        text = open(summary, encoding="utf-8").read() if os.path.exists(summary) else ""
        return code, text

    @staticmethod
    def passes_unmutated(killed):
        """壊していなければ通り、壊していれば killed（または survived）を返す偽の実行。"""
        def run(m):
            if m["id"].startswith("baseline-"):
                return 0, "", (3, 0)
            return (1, "", (3, 1)) if killed else (0, "", (3, 0))
        return run

    def test_終了コード_すべてkilledなら0_survivedなら1(self):
        code, text = self.main(["run"], self.passes_unmutated(True))
        self.assertEqual((code, "1 件中 1 件が捕まった" in text), (0, True))
        self.assertEqual(json.load(open(self.result, encoding="utf-8"))[0]["status"], "killed")
        code, text = self.main(["run"], self.passes_unmutated(False))
        self.assertEqual((code, "❌ survived" in text), (1, True))

    def test_終了コード_基準の失敗と知らないidと一覧の誤りは2(self):
        self.assertEqual(self.main(["run"], lambda m: (1, "", (3, 1)))[0], 2)                  # 壊す前に落ちる
        self.assertEqual(self.main(["run", "--only", "guard,typo"], self.passes_unmutated(True))[0], 2)
        self.assertEqual(self.main(["run"], self.passes_unmutated(True), [entry(find="if (ng) {")])[0], 2)
        self.assertEqual(self.main(["check"], self.passes_unmutated(True), [entry(find="if (ng) {")])[0], 1)
        self.assertEqual(self.main(["check"], self.passes_unmutated(True))[0], 0)

    def test_onlyで絞る(self):
        seen = []

        def run(m):
            seen.append(m["id"])
            return (0, "", (1, 0)) if m["id"].startswith("baseline-") else (1, "", (1, 1))

        code, _ = self.main(["run", "--only", "b"], run, [entry(), entry(id="b")])
        self.assertEqual((code, seen), (0, ["baseline-maven", "b"]))

    def test_SIGTERMとSIGHUPでも元に戻す(self):
        before = self.read()
        for sig in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig):
                def run(m):
                    if m["id"].startswith("baseline-"):
                        return 0, "", (1, 0)
                    os.kill(os.getpid(), sig)
                    time.sleep(1)
                    return 1, "", (1, 1)

                with self.assertRaises(mc.Stopped):
                    self.main(["run"], run)
                self.assertEqual(self.read(), before)
                self.assertFalse(os.path.exists(self.marker))
                self.assertFalse(os.path.exists(self.lock))                       # ロックも外す
                self.assertIsNot(signal.getsignal(sig), mc.on_signal)            # ハンドラは元に戻す

    def test_Ctrl_Cでも元に戻す(self):
        before = self.read()

        def run(m):
            raise KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            mc.run_all([entry()], run, self.root, self.marker)
        self.assertEqual(self.read(), before)

    def test_壊す書き込みの間に来たシグナルは書き終えてから届き_元に戻る(self):
        before = self.read()
        real = mc.mutate

        def mutate_then_signal(m, root, marker):
            original = real(m, root, marker)
            os.kill(os.getpid(), signal.SIGTERM)    # 待たされている（signals_held の中）
            return original

        previous = signal.signal(signal.SIGTERM, mc.on_signal)
        mc.mutate = mutate_then_signal
        try:
            with self.assertRaises(mc.Stopped):
                mc.run_all([entry()], lambda m: self.fail("テストまで進まない"), self.root, self.marker)
        finally:
            mc.mutate = real
            signal.signal(signal.SIGTERM, previous)
        self.assertEqual(self.read(), before)
        self.assertFalse(os.path.exists(self.marker))

    def test_書き込みは置き換えで_権限を変えない(self):
        path = os.path.join(self.root, "A.java")
        os.chmod(path, 0o640)
        mc.write_text(path, "x\n")
        self.assertEqual((oct(os.stat(path).st_mode & 0o777), open(path).read()), ("0o640", "x\n"))
        self.assertEqual([n for n in os.listdir(self.root) if n.startswith(".mutation-")], [])

    def test_別の実行が流れている間は何もしない(self):
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        self.addCleanup(other.kill)
        with open(self.lock, "w") as f:
            f.write(str(other.pid))
        mc.mutate(entry(), self.root, self.marker)               # 相手が壊している最中
        mutated = self.read()
        self.assertEqual(self.main(["check"], self.passes_unmutated(True))[0], 2)
        self.assertEqual(self.main(["run"], self.passes_unmutated(True))[0], 2)
        self.assertEqual(self.read(), mutated)                    # 相手の壊した形を戻さない
        self.assertTrue(os.path.exists(self.marker))
        self.assertEqual(open(self.lock).read(), str(other.pid))  # 相手のロックを消さない

    def test_持ち主のいないロックは取り直す(self):
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        with open(self.lock, "w") as f:
            f.write(str(dead.pid))
        self.assertEqual(self.main(["run"], self.passes_unmutated(True))[0], 0)
        self.assertFalse(os.path.exists(self.lock))

    def grandchild(self, ignore):
        """子が孫を起こし、孫の pid をファイルに書いて待つコマンド。孫は出力の管を持ったまま60秒眠る。"""
        pidfile = os.path.join(self.root, "grandchild.pid")
        child = ("import signal,subprocess,sys,time\n"
                 "g = subprocess.Popen([sys.executable, '-c', {0!r}])\n"
                 "open({1!r}, 'w').write(str(g.pid))\n"
                 "g.wait()\n").format(
            ("import signal,time\n" + "".join("signal.signal(signal.{0}, signal.SIG_IGN)\n".format(n) for n in ignore)
             + "time.sleep(60)\n"), pidfile)
        return [sys.executable, "-c", child], pidfile

    def test_時間切れでは孫のプロセスまで止める(self):
        # SIGINT で止まる孫／SIGINT を無視する孫（SIGTERM で止まる）／どちらも無視する孫（最後の SIGKILL で止まる）
        for ignore in ((), ("SIGINT",), ("SIGINT", "SIGTERM")):
            with self.subTest(ignore=ignore):
                cmd, pidfile = self.grandchild(ignore)
                real = mc.stop_group
                mc.stop_group = lambda p: real(p, 30 if not ignore else 2, 2)
                try:
                    start = time.time()
                    code, _ = mc.run_group(cmd, self.root, timeout=2)
                finally:
                    mc.stop_group = real
                self.assertIsNone(code)
                # 孫が出力の管を持ったまま残ると、ここで孫が終わる（60秒）まで待つ
                self.assertLess(time.time() - start, 25)
                grandchild = int(open(pidfile).read())
                for _ in range(50):
                    if not mc.alive(grandchild):
                        break
                    time.sleep(0.1)
                self.assertFalse(mc.alive(grandchild))
        self.assertEqual(mc.run_group([sys.executable, "-c", "raise SystemExit(3)"], self.root, timeout=5)[0], 3)

    def test_本物の一覧は今のコードに合っている(self):
        self.assertEqual(mc.problems(mc.load()), [])


if __name__ == "__main__":
    unittest.main()
