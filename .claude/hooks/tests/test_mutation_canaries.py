"""mutation_canaries.py（変異のカナリア）のテスト。docs/harness.md §7.22。

守ること：一覧の誤り（find が無い・2回ある・壊していない・知らない runner）を見逃さない／テストが通ったら survived、
落ちたら killed、コンパイルが通らない・テストが流れないなら invalid と分ける／壊したファイルは、テストが落ちても例外でも
必ず元に戻す／本物の一覧（.claude/hooks/mutations.json）は今のコードに合っている。
（ここだけは中の関数を呼ぶ：本物の ./mvnw を変異ごとに流すと遅いので、流す所を差し替える）
"""
import os
import shutil
import sys
import tempfile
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

        results = mc.run_all([entry()], fake, self.root)
        self.assertIn("if (true) {", seen[0])
        self.assertEqual(self.read(), before)
        self.assertEqual(results[0]["status"], "killed")

        def boom(m):
            raise RuntimeError("流せない")

        with self.assertRaises(RuntimeError):
            mc.run_all([entry()], boom, self.root)
        self.assertEqual(self.read(), before)

    def test_基準は壊さずにrunnerごとに1回流し_落ちたものを返す(self):
        calls = []

        def fake(m):
            calls.append((m["runner"], m["tests"]))
            return (1, "", (2, 1)) if m["runner"] == "spa" else (0, "", (4, 0))

        failed = mc.baseline([entry(tests="ATest"), entry(id="b", tests="BTest,ATest"), entry(id="c", runner="spa", tests="t/a.js")], fake)
        self.assertEqual(calls, [("maven", "ATest,BTest"), ("spa", "t/a.js")])
        self.assertEqual(failed, ["spa: t/a.js"])

    def test_まとめはsurvivedとinvalidを目立たせる(self):
        text = mc.summary([{"id": "a", "status": "killed", "detail": "x", "tests": "T", "seconds": 1},
                           {"id": "b", "status": "survived", "detail": "y", "tests": "T", "seconds": 2}])
        self.assertIn("❌ survived", text)
        self.assertIn("2 件中 1 件が捕まった", text)
        self.assertIn("一覧の方を消して黙らせない", text)

    def test_本物の一覧は今のコードに合っている(self):
        self.assertEqual(mc.problems(mc.load()), [])


if __name__ == "__main__":
    unittest.main()
