package com.example.authserver.rules;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * docs どうし・docs と CI の食い違いのうち、字面で判定できるもの（docs/harness.md §3.1・§7.21）。
 * 週次レポートの分析で、reviewer が何度も見つけていた形（`review/docs-sync`）を、前の段に移した。
 * 名前が *RulesTest なので Stop フックでも流れる（ただし Stop フックは docs だけの変更では流れない。`/pre-pr` と CI で必ず流れる）。
 * 見本（カナリア）はこのクラスの中に置く（{@code RfcConformanceRulesTest} と同じ）。
 */
class DocsSyncRulesTest {

    static final String STEPS = "docs/ci-steps";
    static final String VERSION = "docs/version-sync";

    private static final Path CI = Paths.get(".github/workflows/ci.yml");
    private static final Path HARNESS = Paths.get("docs/harness.md");
    private static final Path CLAUDE = Paths.get("CLAUDE.md");
    private static final Path DOCS = Paths.get("docs");

    /** CI の `--steps "verify=…,rp=…"` の段の名前。 */
    private static final Pattern CI_STEPS = Pattern.compile("--steps \"([^\"]+)\"");
    /** docs の版（先頭の数行の最初の vN.M）。 */
    private static final Pattern DOC_VERSION = Pattern.compile("v(\\d+\\.\\d+)");
    /** 先頭から何行までを版の行とみなすか（`> 版 v0.26` や `v0.4（2026-…` の形）。 */
    private static final int HEADER_LINES = 6;

    @Test
    void CIの段の名前はharnessの段の一覧にある() throws IOException {
        Violations v = new Violations("DocsSyncRulesTest");
        checkSteps(CI, read(CI), HARNESS, read(HARNESS), v);
        v.assertNone();
    }

    @Test
    void CLAUDEmdに書いたdocsの版は本文の版と同じ() throws IOException {
        Violations v = new Violations("DocsSyncRulesTest");
        Map<String, String> docs = new LinkedHashMap<String, String>();
        try (Stream<Path> s = Files.list(DOCS)) {
            for (Path p : s.filter(p -> p.toString().endsWith(".md")).sorted().collect(Collectors.toList())) {
                docs.put(p.toString().replace('\\', '/'), read(p));
            }
        }
        checkVersions(CLAUDE, read(CLAUDE), docs, v);
        v.assertNone();
    }

    /**
     * CI が記録する段（`ci/result` の `failed_steps` に出る名前）が、docs/harness.md の `harness-events` の行に
     * `` `名前` `` で書かれていること。段を足したのに docs に書き忘れると、レポートの読み手が名前の意味をたどれない。
     */
    static void checkSteps(Path ci, String ciText, Path harness, String harnessText, Violations v) {
        Matcher m = CI_STEPS.matcher(ciText);
        if (!m.find()) {
            v.add(ci, 1, null, STEPS, "`--steps \"…\"` が見つからない（段ごとの結果を記録していない）",
                    "`harness_events.py ci --steps \"名前=${{ steps.<id>.outcome }},…\"` を記録の段に書く",
                    "docs/harness.md §4（failed_steps・PR #9 Y2 案A）");
            return;
        }
        String[] lines = harnessText.split("\n", -1);
        int row = -1;
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].startsWith("|") && lines[i].contains("harness-events") && lines[i].contains("failed_steps")) {
                row = i;
                break;
            }
        }
        if (row < 0) {
            v.add(harness, 1, null, STEPS, "`harness-events` と `failed_steps` を説明する表の行が無い",
                    "§2 の表に、CI の事象アーティファクトの行（段の名前の一覧つき）を書く",
                    "docs/harness.md §2・§4");
            return;
        }
        int ciLine = lineOf(ciText, m.start());
        for (String step : m.group(1).split(",")) {
            String name = step.split("=", 2)[0].trim();
            if (!name.isEmpty() && !lines[row].contains("`" + name + "`")) {
                v.add(harness, row + 1, lines[row], STEPS,
                        "CI の段 `" + name + "`（" + ci + ":" + ciLine + "）が、`failed_steps` の段の一覧に無い",
                        "この行の段の名前の一覧に `" + name + "` を足す（どの版で何の段を足したかも）",
                        "docs/harness.md §4（failed_steps）。週次レポートの分析（§7.21）で reviewer が見つけていた形（PR #18）");
            }
        }
    }

    /**
     * CLAUDE.md で `` `docs/X.md` `` の後に書いた版（同じ行の最初の vN.M）が、その docs の先頭の版と同じこと。
     * docs の版を上げて CLAUDE.md の要約を直し忘れると、CLAUDE.md を読むエージェントが古い版を前提にする。
     */
    static void checkVersions(Path claude, String claudeText, Map<String, String> docs, Violations v) {
        String[] lines = claudeText.split("\n", -1);
        for (Map.Entry<String, String> doc : docs.entrySet()) {
            String actual = headerVersion(doc.getValue());
            if (actual == null) {
                continue;
            }
            String ref = "`" + doc.getKey() + "`";
            for (int i = 0; i < lines.length; i++) {
                int at = lines[i].indexOf(ref);
                if (at < 0) {
                    continue;
                }
                Matcher m = DOC_VERSION.matcher(lines[i].substring(at + ref.length()));
                if (m.find() && !m.group(1).equals(actual)) {
                    v.add(claude, i + 1, lines[i], VERSION,
                            ref + " の版が v" + m.group(1) + " と書いてあるが、本文は v" + actual,
                            "CLAUDE.md の版を v" + actual + " にし、要約にその版で変わったことを足す",
                            "CLAUDE.md「設計・判断の記録」。週次レポートの分析（docs/harness.md §7.21）で reviewer が見つけていた形（PR #4・#22・#23）");
                }
            }
        }
    }

    static String headerVersion(String text) {
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < Math.min(HEADER_LINES, lines.length); i++) {
            Matcher m = DOC_VERSION.matcher(lines[i]);
            if (m.find()) {
                return m.group(1);
            }
        }
        return null;
    }

    private static int lineOf(String text, int offset) {
        int line = 1;
        for (int i = 0; i < offset; i++) {
            if (text.charAt(i) == '\n') {
                line++;
            }
        }
        return line;
    }

    private static String read(Path p) throws IOException {
        return new String(Files.readAllBytes(p), StandardCharsets.UTF_8);
    }

    // ---- カナリア（見本。記録しない） ----

    private static final String CI_SAMPLE = "      - run: python3 x.py ci --steps \"verify=${{ a }},e2e=${{ b }}\"\n";
    private static final String HARNESS_ROW = "| CI の事象アーティファクト `harness-events` | 落ちた段 `failed_steps`（`verify`・`e2e`） |\n";

    private static List<String> stepHits(String ci, String harness) {
        Violations v = new Violations("DocsSyncRulesTest", false);
        checkSteps(CI, ci, HARNESS, harness, v);
        return v.ruleIds();
    }

    private static List<String> versionHits(String claude, String doc) {
        Violations v = new Violations("DocsSyncRulesTest", false);
        Map<String, String> docs = new LinkedHashMap<String, String>();
        docs.put("docs/x.md", doc);
        checkVersions(CLAUDE, claude, docs, v);
        return v.ruleIds();
    }

    @Test
    void 段の一覧がそろっていれば当たらない() {
        assertThat(stepHits(CI_SAMPLE, HARNESS_ROW)).isEmpty();
    }

    @Test
    void docsに無い段があれば当たる() {
        assertThat(stepHits(CI_SAMPLE.replace("e2e=", "rp="), HARNESS_ROW)).containsExactly(STEPS);
        // 名前が地の文に出ているだけでは足りない（`名前` で一覧に書く）
        assertThat(stepHits(CI_SAMPLE, HARNESS_ROW.replace("`e2e`", "e2e"))).containsExactly(STEPS);
    }

    @Test
    void 段の記録や段の一覧の行が無ければ当たる() {
        assertThat(stepHits("run: python3 x.py ci --status ok\n", HARNESS_ROW)).containsExactly(STEPS);
        assertThat(stepHits(CI_SAMPLE, "| ほかの行 | `verify`・`e2e` |\n")).containsExactly(STEPS);
    }

    @Test
    void 版がそろっていれば当たらない() {
        assertThat(versionHits("- `docs/x.md` — 中身（v0.4＝要約）\n", "# X\n\nv0.4（2026-12-26）\n")).isEmpty();
        assertThat(versionHits("- `docs/x.md` — 中身\n", "# X\n\n> 版 v0.4\n")).isEmpty();          // 版を書いていない行は見ない
        assertThat(versionHits("- `docs/x.md`（v0.1）\n", "# X\n\n本文だけ\n")).isEmpty();          // 版の無い docs は見ない
        assertThat(versionHits("- `docs/xy.md`（v0.1）\n", "# X\n\n> 版 v0.4\n")).isEmpty();         // 別の docs
        // 先頭の数行に版が無い docs は、本文の途中の vN.M を版とみなさない
        assertThat(versionHits("- `docs/x.md`（v0.1）\n", "# X\n\n" + "本文\n".repeat(10) + "v0.9 の話\n")).isEmpty();
    }

    @Test
    void 版が食い違えば当たる() {
        assertThat(versionHits("全体像は `docs/x.md`（v0.3＝要約）。\n", "# X\n\n> 版 v0.4（新しい）／← v0.3\n"))
                .containsExactly(VERSION);
        // 本文の版は先頭の版（下の履歴の v0.9 に引っぱられない）
        assertThat(versionHits("`docs/x.md`（v0.9）\n", "# X\n\n> 版 v0.4\n\n" + "本文\n".repeat(10) + "v0.9 の話\n"))
                .containsExactly(VERSION);
    }

    @Test
    void 先頭の版はheaderVersionで読む() {
        List<String> got = new ArrayList<String>();
        got.add(headerVersion("# T\n\n> 版 v0.26（x）／← v0.25\n"));
        got.add(headerVersion("# T\n\nv0.4（2026）\n"));
        got.add(headerVersion("# T\n\n本文\n"));
        assertThat(got).containsExactly("0.26", "0.4", null);
    }
}
