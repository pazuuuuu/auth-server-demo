package com.example.authserver.rules;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * docs/rfc-conformance.md の対応表が、実在するテストと規約を指しているかを確かめる（ルールID {@code docs/rfc-trace}）。
 * テストの名前を変えた・消したのに表が古いまま、「テスト」と書いたのに何も指していない、を落とす。
 * 下半分はわざと壊した表で当たることを見るカナリア（docs/harness.md §5 段階1「入れたルールは1回わざと破って落ちることを確かめる」）。
 */
class RfcConformanceRulesTest {

    static final Path DOC = Paths.get("docs/rfc-conformance.md");
    private static final Path TESTS = Paths.get("src/test/java");
    private static final Path RULES = Paths.get("src/test/java/com/example/authserver/rules/AuthRules.java");
    private static final String RULE = "docs/rfc-trace";
    private static final String BASIS = "docs/rfc-conformance.md「扱い」";

    private static final Pattern REF = Pattern.compile("`([^`]+)`");
    private static final Pattern TEST_REF = Pattern.compile("^(\\w+)#(\\S+)$");
    private static final Pattern RULE_REF = Pattern.compile("^(?!review/)[a-z0-9]+/[a-z0-9-]+$");   // review/… は reviewer の観点（§3.2）で規約ではない
    private static final Pattern ID = Pattern.compile("^`([a-z0-9-]+)`$");
    private static final Set<String> NEEDS_REF = Set.of("テスト", "規約");
    private static final Set<String> NEEDS_REASON = Set.of("未", "対象外");
    /** 同じ単純名のテストクラスが2つあるときの印（どちらのメソッドか決められない）。 */
    static final String AMBIGUOUS = "\u0000ambiguous";
    /**
     * 表の行の数（ラチェット）。表の決まりは「行を消さずに扱いを変える」なので、減ったら落とす。増えても落として、ここを上げさせる（上げ忘れた行が守られない、を防ぐ）。
     */
    static final int MIN_ROWS = 31;

    @Test
    void 対応表は実在するテストと規約を指す() throws IOException {
        Map<String, String> sources;
        try (Stream<Path> s = Files.walk(TESTS)) {
            sources = s.filter((p) -> p.toString().endsWith(".java")).collect(Collectors.toMap(
                    (p) -> p.getFileName().toString().replaceFirst("\\.java$", ""), RfcConformanceRulesTest::readQuietly, (a, b) -> AMBIGUOUS));
        }
        String rules = Files.readString(RULES, StandardCharsets.UTF_8);
        Violations v = new Violations("RfcConformanceRulesTest");

        int rows = check(DOC, Files.readAllLines(DOC, StandardCharsets.UTF_8), sources::get, rules, v);

        v.assertNone();
        assertThat(rows).as("対応表の行が %d 行でない。減ったなら：行は消さずに扱いを変える（見出し「## 対応表」が変わった？）。"
                + "増やしたなら：MIN_ROWS を %d に上げる（下限を今の行数に追いつかせる）", MIN_ROWS, rows).isEqualTo(MIN_ROWS);
    }

    /**
     * 「## 対応表」の下の表を読み、行ごとに確かめる。
     *
     * @param testSource クラス名 → そのテストのソース（無ければ null）
     * @param rules      規約のソース（ルールID を {@code "<ID>"} として含む）
     * @return 読んだ行の数
     */
    static int check(Path doc, List<String> lines, Function<String, String> testSource, String rules, Violations v) {
        boolean inTable = false;
        int rows = 0;
        Set<String> ids = new HashSet<>();
        for (int i = 0; i < lines.size(); i++) {
            String raw = lines.get(i);
            String line = raw.trim();
            if (line.startsWith("## ")) {
                inTable = line.equals("## 対応表");
                continue;
            }
            if (!inTable || !line.startsWith("|") || line.startsWith("| ID ") || line.startsWith("|---")) {
                continue;
            }
            int n = i + 1;
            String[] cells = line.substring(1, line.endsWith("|") ? line.length() - 1 : line.length()).split("\\|", -1);
            if (cells.length != 5) {
                v.add(doc, n, raw, RULE, "対応表の列が5つでない（" + cells.length + "）",
                        "ID・出典・要件・扱い・確かめるもの の5列にする（セルの中で | を使わない）", BASIS);
                continue;
            }
            rows++;
            String id = cells[0].trim();
            String status = cells[3].trim();
            String refsCell = cells[4].trim();
            Matcher idm = ID.matcher(id);
            if (!idm.matches()) {
                v.add(doc, n, raw, RULE, "ID の形が違う（" + id + "）", "`小文字-と-数字` をバッククォートで囲む", BASIS);
            } else if (!ids.add(idm.group(1))) {
                v.add(doc, n, raw, RULE, "ID が重複している（" + id + "）", "別の ID にするか、行をまとめる", BASIS);
            }
            if (!NEEDS_REF.contains(status) && !NEEDS_REASON.contains(status)) {
                v.add(doc, n, raw, RULE, "扱いが「テスト・規約・未・対象外」のどれでもない（" + status + "）", "4つのどれかにする", BASIS);
                continue;
            }
            List<String> refs = new ArrayList<>();
            Matcher rm = REF.matcher(refsCell);
            while (rm.find()) {
                refs.add(rm.group(1));
            }
            boolean anyTest = false;
            boolean anyRule = false;
            for (String ref : refs) {
                Matcher tm = TEST_REF.matcher(ref);
                if (tm.matches()) {
                    anyTest = true;
                    String source = testSource.apply(tm.group(1));
                    if (AMBIGUOUS.equals(source)) {
                        v.add(doc, n, raw, RULE, "同じ名前のテストクラスが2つあり、どちらか決められない（" + ref + "）",
                                "テストクラスの名前を重ならないようにする", BASIS);
                    } else if (source == null) {
                        v.add(doc, n, raw, RULE, "テストのクラスが無い（" + ref + "）",
                                "クラス名を直すか、消したならこの行の扱いを「未」にして理由を書く", BASIS);
                    } else {
                        String problem = method(source, tm.group(2));
                        if (problem != null) {
                            v.add(doc, n, raw, RULE, "テストのメソッドが" + problem + "（" + ref + "）",
                                    "メソッド名を今の名前に直すか、消した・止めたならこの行の扱いを「未」にして理由を書く", BASIS);
                        }
                    }
                } else if (RULE_REF.matcher(ref).matches()) {
                    if (NEEDS_REASON.contains(status) && !rules.contains("\"" + ref + "\"")) {
                        continue;   // 未・対象外の理由に書いた経路など（oauth2/authorize）。実在する規約だけを「指した」とみなす
                    }
                    anyRule = true;
                    if (!rules.contains("\"" + ref + "\"")) {
                        v.add(doc, n, raw, RULE, "規約のルールID が無い（" + ref + "）",
                                "docs/harness.md §3.1 のルールID に直す", BASIS);
                    }
                } else if (NEEDS_REF.contains(status)) {
                    v.add(doc, n, raw, RULE, "読めない参照（" + ref + "）",
                            "`クラス名#メソッド名` か `分類/名前` のルールID だけを書く（説明は要件の列へ）", BASIS);
                }
            }
            if ("テスト".equals(status) && !anyTest) {
                v.add(doc, n, raw, RULE, "扱いが「テスト」なのにテストを指していない",
                        "`クラス名#メソッド名` を書く。字面のチェックだけなら扱いを「規約」にする", BASIS);
            }
            if ("規約".equals(status) && !anyRule) {
                v.add(doc, n, raw, RULE, "扱いが「規約」なのにルールID を指していない", "`分類/名前` のルールID を書く", BASIS);
            }
            if (NEEDS_REASON.contains(status) && (anyTest || anyRule || refsCell.replaceAll("`[^`]*`", "").trim().length() < 5)) {
                v.add(doc, n, raw, RULE, "扱いが「" + status + "」なのに理由が無いか、テスト・規約を指している",
                        "なぜ" + status + "か・次に何をするかを文で書く。確かめているなら扱いを「テスト」「規約」にする", BASIS);
            }
        }
        return rows;
    }

    /**
     * テストのソースに、そのメソッドが動く形であるか。問題が無ければ null、あれば何が問題か。
     * コメントの中だけにある・{@code @Disabled} が付いている、は無いのと同じに扱う。
     */
    static String method(String source, String name) {
        String[] lines = source.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String t = lines[i].trim();
            if (!t.contains("void " + name + "(") || t.startsWith("//") || t.startsWith("*") || t.startsWith("/*")) {
                continue;
            }
            // 注釈は同じ行の前と、上に続く @ の行
            StringBuilder annotations = new StringBuilder(t.substring(0, t.indexOf("void " + name + "(")));
            for (int k = i - 1; k >= 0 && lines[k].trim().startsWith("@"); k--) {
                annotations.append(' ').append(lines[k].trim());
            }
            if (annotations.indexOf("@Disabled") >= 0) {
                return "止められている（@Disabled）";
            }
            if (!annotations.toString().matches("(?s).*@(Test|ParameterizedTest|RepeatedTest|TestFactory)\\b.*")) {
                return "テストでない（@Test が無い）";
            }
            if (classDisabled(lines, i)) {
                return "止められている（クラスに @Disabled）";
            }
            return null;
        }
        return "無い";
    }

    /** {@code line} より上で最後に宣言したクラスの、すぐ上の注釈に @Disabled があるか。 */
    private static boolean classDisabled(String[] lines, int line) {
        for (int k = line - 1; k >= 0; k--) {
            String t = lines[k].trim();
            if (t.matches("(?:@\\S+\\s+)*(?:(?:public|protected|private|static|final|abstract)\\s+)*class\\s+\\w+.*")) {
                if (t.contains("@Disabled")) {
                    return true;
                }
                for (int a = k - 1; a >= 0 && lines[a].trim().startsWith("@"); a--) {
                    if (lines[a].trim().startsWith("@Disabled")) {
                        return true;
                    }
                }
                return false;
            }
        }
        return false;
    }

    private static String readQuietly(Path p) {
        try {
            return Files.readString(p, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(p.toString(), e);
        }
    }

    // --- カナリア（わざと壊した表で当たるか。記録はしない） ---

    private static final Map<String, String> SOURCES = Map.of(
            "FooTest", "class FooTest {\n    @Test\n    void 守る() {}\n\n    @Disabled(\"x\")\n    @Test\n    void 止めた() {}\n\n    // void 消した() {}\n"
                    + "    @Disabled @Test void 同じ行で止めた() {}\n    void ただのメソッド() {}\n}\n",
            "OffTest", "@Disabled(\"x\")\nclass OffTest {\n    @Test\n    void 守る() {}\n}\n",
            "DupTest", AMBIGUOUS);
    private static final String RULES_SOURCE = "v.add(file, n, raw, \"web/csrf-disable\", ...";

    private static List<String> hits(String... rows) {
        List<String> lines = new ArrayList<>(Arrays.asList("# x", "## 対応表", "", "| ID | 出典 | 要件 | 扱い | 確かめるもの |", "|---|---|---|---|---|"));
        lines.addAll(Arrays.asList(rows));
        Violations v = new Violations("canary", false);
        check(Paths.get("docs/canary.md"), lines, SOURCES::get, RULES_SOURCE + " \"oauth2/x9\"", v);
        return v.ruleIds();
    }

    @Test
    void 正しい表には当たらない() {
        assertThat(hits(
                "| `a` | RFC 1 | x | テスト | `FooTest#守る`・`web/csrf-disable` |",
                "| `b` | RFC 1 | x | 規約 | `web/csrf-disable` |",
                "| `c` | RFC 1 | x | 未 | テストが無い。次の PR で足す |",
                "| `d` | RFC 1 | x | 対象外 | 使っていない機能 |",
                "| `e` | RFC 1 | x | 未 | 経路 `oauth2/authorize` のテストがまだ無い |")).isEmpty();
    }

    @Test
    void 消えたテストや規約を指していれば当たる() {
        assertThat(hits("| `a` | RFC 1 | x | テスト | `FooTest#消えた` |")).containsExactly(RULE);
        assertThat(hits("| `a` | RFC 1 | x | テスト | `BarTest#守る` |")).containsExactly(RULE);
        assertThat(hits("| `a` | RFC 1 | x | 規約 | `web/no-such-rule` |")).containsExactly(RULE);
        assertThat(hits("| `a` | RFC 1 | x | テスト | `FooTest#止めた` |")).containsExactly(RULE);       // @Disabled
        assertThat(hits("| `a` | RFC 1 | x | テスト | `FooTest#消した` |")).containsExactly(RULE);       // コメントの中だけ
        assertThat(hits("| `a` | RFC 1 | x | テスト | `DupTest#守る` |")).containsExactly(RULE);        // 同じ単純名のクラスが2つ
        assertThat(hits("| `a` | RFC 1 | x | テスト | `FooTest#守る`・`FooTest.守る` |")).containsExactly(RULE); // 読めない参照
        assertThat(hits("| `a` | RFC 1 | x | 規約 | `oauth2/x9` |")).isEmpty();                         // 数字を含むルールID も読む
        assertThat(hits("| `a` | RFC 1 | x | テスト | `FooTest#同じ行で止めた` |")).containsExactly(RULE); // 同じ行の @Disabled
        assertThat(hits("| `a` | RFC 1 | x | テスト | `FooTest#ただのメソッド` |")).containsExactly(RULE); // @Test が無い
        assertThat(hits("| `a` | RFC 1 | x | テスト | `OffTest#守る` |")).containsExactly(RULE);        // クラスに @Disabled
    }

    @Test
    void 扱いと確かめるものが食い違えば当たる() {
        assertThat(hits("| `a` | RFC 1 | x | テスト | `web/csrf-disable` |")).containsExactly(RULE);   // テストを指していない
        assertThat(hits("| `a` | RFC 1 | x | 規約 | 字面で見ている |")).containsExactly(RULE);           // ルールID が無い
        assertThat(hits("| `a` | RFC 1 | x | 未 | |")).containsExactly(RULE);                         // 理由が無い
        assertThat(hits("| `a` | RFC 1 | x | 未 | `FooTest#守る` |")).containsExactly(RULE);           // 確かめているのに未
        assertThat(hits("| `a` | RFC 1 | x | 守る | `FooTest#守る` |")).containsExactly(RULE);         // 扱いの語が違う
    }

    @Test
    void 表の形が崩れていれば当たる() {
        assertThat(hits("| `a` | RFC 1 | x | テスト |")).containsExactly(RULE);                         // 列が足りない
        assertThat(hits("| A | RFC 1 | x | テスト | `FooTest#守る` |")).containsExactly(RULE);          // ID の形
        assertThat(hits("| `a` | RFC 1 | x | テスト | `FooTest#守る` |", "| `a` | RFC 1 | y | テスト | `FooTest#守る` |"))
                .containsExactly(RULE);                                                                // ID の重複
    }

    @Test
    void 対応表の外の表は読まない() {
        assertThat(hits("", "## 扱い", "| `テスト` | 意味 | 書くこと |")).isEmpty();
    }
}
