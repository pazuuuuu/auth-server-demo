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
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * docs どうし・docs と CI の食い違いのうち、字面で判定できるもの（docs/harness.md §3.1・§7.21）。
 * あわせて、クラウドに置く設定（`render.yaml`・PostgreSQL だけで流す SQL・`Dockerfile` の DB の CA）のうち、テストでは流れないので字面で見るもの（§7.23・§7.25）。
 * 週次レポートの分析で、reviewer が何度も見つけていた形（`review/docs-sync`）を、前の段に移した。
 * 名前が *RulesTest なので Stop フックでも流れる（ただし Stop フックは `src/`・`pom.xml` の変更でしか流れない＝docs・CLAUDE.md・ci.yml だけの変更では流れない。`/pre-pr` と CI で必ず流れる）。
 * 見本（カナリア）はこのクラスの中に置く（{@code RfcConformanceRulesTest} と同じ）。
 */
class DocsSyncRulesTest {

    static final String STEPS = "docs/ci-steps";
    static final String VERSION = "docs/version-sync";
    static final String RENDER = "config/render-env";
    static final String RLS = "db/rls-all-tables";
    static final String DB_CA = "db/ca-in-image";
    static final String USER_ROWS = "db/user-rows-expire";
    static final String VIEWPOINTS = "docs/reviewer-viewpoints";
    static final String ADR = "docs/adr-sync";

    private static final Path CI = Paths.get(".github/workflows/ci.yml");
    private static final Path HARNESS = Paths.get("docs/harness.md");
    private static final Path REVIEWER = Paths.get(".claude/agents/harness-reviewer.md");
    /** 表の行の頭の観点ID（`| `review/xxx` |`）。 */
    private static final Pattern VIEWPOINT_ROW = Pattern.compile("^\\| `(review/[^`\\s]+)` \\|");
    /** 表の見出しの行（最初のセルがちょうど `観点ID`）。見ることの文に「観点ID」とあるだけの行は飛ばさない。 */
    private static final Pattern TABLE_HEAD = Pattern.compile("^\\s*\\|\\s*観点ID\\s*\\|");
    /** 表の区切りの行（`|---|---|`）。 */
    private static final Pattern TABLE_RULE = Pattern.compile("^\\s*\\|[-:| ]+\\|\\s*$");
    private static final Path CLAUDE = Paths.get("CLAUDE.md");
    private static final Path DOCS = Paths.get("docs");
    private static final Path RENDER_YAML = Paths.get("render.yaml");
    private static final Path ADR_DIR = Paths.get("docs/adr");
    private static final Path TEST_JAVA = Paths.get("src/test/java");
    /** 環境変数の名前が書いてあるはずのファイル（ADR が指す名前が、どこかにあれば通る）。 */
    private static final List<Path> ENV_SOURCES = List.of(Paths.get(".env.example"), Paths.get("render.yaml"),
            Paths.get("src/main/resources/application.properties"));

    /** ADR の見出し（この順で、全部ある。docs/adr/README.md）。 */
    static final List<String> ADR_HEADINGS = List.of("状態", "背景", "決めたこと", "比べた案", "結果", "確かめ方", "関連");
    private static final Pattern ADR_FILE = Pattern.compile("^(\\d{4})-[a-z0-9-]+\\.md$");
    /** README の一覧の行（`| [0001](0001-x.md) | 判断 | 状態 |`）。 */
    private static final Pattern ADR_ROW = Pattern.compile("(?m)^\\|\\s*\\[(\\d{4})\\]\\(([^)]+)\\)\\s*\\|[^|]*\\|\\s*([^|]*?)\\s*\\|\\s*$");
    private static final Pattern ADR_STATE = Pattern.compile("^(提案|採用|やめた|置き換えた（→ (\\d{4})）)");
    private static final Pattern ADR_TEST = Pattern.compile("`([A-Z]\\w*Test)(?:#[^`]*)?`");
    private static final Pattern ADR_SECTION = Pattern.compile("`(docs/[\\w./-]+\\.md)`\\s*((?:§\\d+(?:\\.\\d+)*(?:・)?)+)");
    private static final Pattern ADR_ENV = Pattern.compile("`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)(?:=[^`]*)?`");
    private static final Pattern ADR_PATH = Pattern.compile("`((?:[\\w.-]+/)+[\\w.-]+\\.(?:java|js|ts|md|yml|yaml|json|properties|sql|py|html|sh|crt|xml))`");

    /** render.yaml に値を書いてよい環境変数（秘密でも、作るまで決まらない URL でもないもの）。ほかは Render の画面で入れる（docs/deploy.md）。 */
    static final Set<String> PLAIN_VALUES = Set.of("FORWARD_HEADERS_STRATEGY", "CLIENT_IP_HEADER", "NODE_VERSION");
    private static final Pattern ENV_KEY = Pattern.compile("^(\\s*)- key:\\s*(\\S+)\\s*$");
    /** `key:` を含むと読める行（読めた `- key:` の行と数を比べ、字面で読めない書き方を黙って見逃さない）。 */
    private static final Pattern ANY_KEY = Pattern.compile("^\\s*-?\\s*\\{?\\s*key\\s*:");
    private static final Path SCHEMA = Paths.get("src/main/resources/schema.sql");
    private static final Path SCHEMA_PG = Paths.get("src/main/resources/schema-postgresql.sql");
    private static final Path EXPIRY = Paths.get("src/main/java/com/example/authserver/service/SignupExpiryService.java");
    /** 利用者に結びつかない表（登録から30日で消さなくてよい）。表を足してここに入れるときは、理由を書く。 */
    static final Map<String, String> NOT_USER_ROWS = Map.of("oauth2_registered_client", "登録したクライアント（利用者ではない）");
    private static final Path MAIN_PROPERTIES = Paths.get("src/main/resources/application.properties");
    private static final Path DOCKERFILE = Paths.get("Dockerfile");
    static final Path DB_CA_FILE = Paths.get("src/main/docker/supabase-root-2021.crt");
    /** CA の期限がこれより近ければ当たる（差し替えの準備を始める）。 */
    static final java.time.Duration CA_MIN_REMAINING = java.time.Duration.ofDays(180);
    private static final Pattern CREATE_TABLE = Pattern.compile("(?im)^\\s*CREATE TABLE IF NOT EXISTS\\s+(\\w+)");

    /** CI の `--steps "verify=…,rp=…"` の段の名前。 */
    private static final Pattern CI_STEPS = Pattern.compile("--steps \"([^\"]+)\"");
    /** docs の版（先頭の数行の最初の vN.M）。 */
    private static final Pattern DOC_VERSION = Pattern.compile("v(\\d+\\.\\d+)");
    /**
     * CLAUDE.md の版の要約（`vN.M＝要約`）。節を足した版の注記（`§7.11（v0.17）`）やライブラリの版（`v3.2`）は
     * 「今の版」ではないので見ない（PR の reviewer 1周目 Y2 案A）。
     */
    private static final Pattern SUMMARY_VERSION = Pattern.compile("v(\\d+\\.\\d+)＝");
    /**
     * CLAUDE.md で版の要約（`vN.M＝`）を見つけた行の下限（今は harness・test-rp・deploy・SLO の4行）。
     * 要約の書き方がずれて（`＝` を落とす等）規約が何も見なくなったら、黙らずに落とす。docs を減らしたら下げてよい。
     */
    static final int MIN_SUMMARIES = 3;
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
        int seen = checkVersions(CLAUDE, read(CLAUDE), docs, v);
        if (seen < MIN_SUMMARIES) {
            v.add(CLAUDE, 1, null, VERSION,
                    "docs の版の要約（`` `docs/X.md` ``（vN.M＝…））が " + seen + " 行しか見つからない（下限 " + MIN_SUMMARIES + "）。規約が黙って効かなくなっている",
                    "要約を `vN.M＝要約` の形（全角の＝・空白なし）で書く。docs を減らしたのなら MIN_SUMMARIES を下げる",
                    "docs/harness.md §3.1（`docs/version-sync`）・§7.21");
        }
        v.assertNone();
    }

    @Test
    void renderyamlの環境変数は秘密を書かずプロキシのヘッダーを信じる() throws IOException {
        Violations v = new Violations("DocsSyncRulesTest");
        checkRender(RENDER_YAML, read(RENDER_YAML), v);
        v.assertNone();
    }

    /**
     * render.yaml の環境変数（`- key:` の行）が、決めた3つの形のどれかであること：値を書いてよいもの（{@link #PLAIN_VALUES}）だけ `value:`／
     * ほかは `sync: false`（Render の画面で入れる）か `generateValue: true`（Render が作る）。公開のリポジトリに秘密を書く口を塞ぐ。
     * あわせて、`FORWARD_HEADERS_STRATEGY` が `native` であること（無いと、パスキーでログインしても RP に戻らない＝docs/test-rp.md §6.1。
     * CloudSettingsTest は設定を自分で渡すので、この行を消しても落ちない）。
     * `CLIENT_IP_HEADER` が `CF-Connecting-IP` であること（無いと Render の前の Cloudflare の中継のアドレスで数え、登録の回数制限がほぼ効かない＝
     * docs/deploy.md §10.2。SignupBehindCloudflareTest も設定を自分で渡すので、この行を消しても落ちない）。
     */
    static void checkRender(Path file, String text, Violations v) {
        String[] lines = text.split("\n", -1);
        boolean nativeSeen = false;
        boolean clientIpSeen = false;
        for (int i = 0; i < lines.length; i++) {
            Matcher m = ENV_KEY.matcher(lines[i]);
            if (!m.matches()) {
                if (ANY_KEY.matcher(lines[i]).find()) {
                    v.add(file, i + 1, lines[i], RENDER, "この規約が字面で読めない書き方の `key:`（行末のコメント・`key` が先頭でない・1行の `{ key: … }` など）",
                            "`- key: 名前` だけの行にし、`value:`・`sync:`・`generateValue:` は次の行に書く",
                            "docs/harness.md §3（`config/render-env` の限界）・§7.23");
                }
                continue;
            }
            String key = m.group(2);
            String inner = m.group(1) + "  ";
            String value = null;
            boolean fromDashboard = false;
            for (int j = i + 1; j < lines.length && lines[j].startsWith(inner) && !lines[j].trim().startsWith("- "); j++) {
                String t = lines[j].trim();
                if (t.startsWith("value:")) {
                    value = t.substring("value:".length()).trim().replace("\"", "");
                } else if (t.equals("sync: false") || t.equals("generateValue: true")) {
                    fromDashboard = true;
                }
            }
            if (value != null && !PLAIN_VALUES.contains(key)) {
                v.add(file, i + 1, lines[i], RENDER, "環境変数 `" + key + "` の値を render.yaml に書いている（公開のリポジトリに残る）",
                        "`value:` を消して `sync: false`（Render の画面で入れる）か `generateValue: true` にする。秘密でも URL でもない設定なら PLAIN_VALUES に足す",
                        "docs/deploy.md §2・§4／docs/harness.md §7.23");
            } else if (value == null && !fromDashboard) {
                v.add(file, i + 1, lines[i], RENDER, "環境変数 `" + key + "` に値の入れ方（`value:`・`sync: false`・`generateValue: true`）が無い",
                        "どれか1つを書く（秘密なら `sync: false`）", "docs/deploy.md §2／docs/harness.md §7.23");
            }
            if (key.equals("FORWARD_HEADERS_STRATEGY") && "native".equals(value)) {
                nativeSeen = true;
            }
            if (key.equals("CLIENT_IP_HEADER") && "CF-Connecting-IP".equals(value)) {
                clientIpSeen = true;
            }
        }
        if (!clientIpSeen) {
            v.add(file, 1, null, RENDER, "認可サーバの `CLIENT_IP_HEADER` が `CF-Connecting-IP` になっていない",
                    "`- key: CLIENT_IP_HEADER` と `value: CF-Connecting-IP` を認可サーバの envVars に書く",
                    "docs/deploy.md §10.2／docs/harness.md §7.27");
        }
        if (!nativeSeen) {
            v.add(file, 1, null, RENDER, "認可サーバの `FORWARD_HEADERS_STRATEGY` が `native` になっていない",
                    "`- key: FORWARD_HEADERS_STRATEGY` と `value: native` を認可サーバの envVars に書く",
                    "docs/deploy.md §2・§4／docs/test-rp.md §6.1／docs/harness.md §7.23");
        }
    }

    @Test
    void 送り元のヘッダーはCLIENT_IP_HEADERで渡し既定は空() throws IOException {
        Violations v = new Violations("DocsSyncRulesTest");
        checkClientIpProperty(MAIN_PROPERTIES, read(MAIN_PROPERTIES), v);
        v.assertNone();
    }

    private static final Pattern CLIENT_IP_LINE =
            Pattern.compile("(?m)^server\\.tomcat\\.remoteip\\.remote-ip-header=\\$\\{CLIENT_IP_HEADER:}\\s*$");

    /**
     * 既定の properties が、render.yaml の `CLIENT_IP_HEADER` を Tomcat に渡し、既定は空であること（docs/deploy.md §10.2）。
     * テストの properties は本番のものを読まないので、行を消しても SignupBehindCloudflareTest は落ちない。既定を空でない値にすると、
     * `FORWARD_HEADERS_STRATEGY=none` の所でも Tomcat がプロキシのヘッダーを信じる（SignupWithoutProxyTest は設定を自分で渡す）。だから字面で見る。
     */
    static void checkClientIpProperty(Path file, String text, Violations v) {
        if (!CLIENT_IP_LINE.matcher(text).find()) {
            v.add(file, 1, null, RENDER, "`server.tomcat.remoteip.remote-ip-header=${CLIENT_IP_HEADER:}` の行が無い（行頭から。既定は空）",
                    "この形の行を書く。既定に値を入れると none の所でもプロキシのヘッダーを信じる",
                    "docs/deploy.md §10.2／docs/harness.md §7.27");
        }
    }

    @Test
    void PostgreSQLでは全部の表のRLSを有効にする() throws IOException {
        Violations v = new Violations("DocsSyncRulesTest");
        checkRls(SCHEMA, read(SCHEMA), SCHEMA_PG, read(SCHEMA_PG), MAIN_PROPERTIES, read(MAIN_PROPERTIES), v);
        v.assertNone();
    }

    /**
     * Supabase の Data API から表を見えなくする2枚目の壁（docs/deploy.md §4）。テストの H2 では流れないので字面で見る：
     * `schema.sql` で作る表すべてに `schema-postgresql.sql` の `ALTER TABLE 名前 ENABLE ROW LEVEL SECURITY` がある／
     * 既定の properties で platform が postgresql で、`schema-locations` が `schema.sql` から始まり platform の SQL も読む。
     * 表を足して書き忘れる・設定の行を消すと、既にある DB では起動も通って黙って壁が1枚になる。
     */
    static void checkRls(Path schema, String schemaText, Path pg, String pgText, Path props, String propsText, Violations v) {
        Matcher m = CREATE_TABLE.matcher(schemaText);
        while (m.find()) {
            String table = m.group(1);
            Pattern enable = Pattern.compile("(?im)^\\s*ALTER TABLE\\s+" + Pattern.quote(table) + "\\s+ENABLE ROW LEVEL SECURITY\\s*;");
            if (!enable.matcher(pgText).find()) {
                v.add(pg, 1, null, RLS, "表 `" + table + "`（" + schema + ":" + lineOf(schemaText, m.start()) + "）の RLS を有効にしていない",
                        "`ALTER TABLE " + table + " ENABLE ROW LEVEL SECURITY;` を足す", "docs/deploy.md §4／docs/harness.md §7.23");
            }
        }
        if (!Pattern.compile("(?m)^spring\\.sql\\.init\\.platform=postgresql\\s*$").matcher(propsText).find()
                || !Pattern.compile("(?m)^spring\\.sql\\.init\\.schema-locations=classpath:schema\\.sql,\\S*schema-\\$\\{spring\\.sql\\.init\\.platform\\}\\.sql\\s*$")
                        .matcher(propsText).find()) {
            v.add(props, 1, null, RLS, "既定の properties で、PostgreSQL だけの SQL（RLS）を schema.sql の後に流す設定が無い",
                    "`spring.sql.init.platform=postgresql` と `spring.sql.init.schema-locations=classpath:schema.sql,optional:classpath:schema-${spring.sql.init.platform}.sql` を書く",
                    "docs/deploy.md §2・§4／docs/harness.md §7.23");
        }
    }

    @Test
    void 利用者に結びつく表はどれも登録から30日で消す() throws IOException {
        Violations v = new Violations("DocsSyncRulesTest");
        checkUserRows(SCHEMA, read(SCHEMA), EXPIRY, read(EXPIRY), v);
        v.assertNone();
    }

    /**
     * 登録の画面の約束（約30日で消す。docs/deploy.md §12）を、表を足したときに破らない：`schema.sql` で作る表がどれも、
     * `SignupExpiryService` の `DELETE FROM 名前` に出てくるか、{@link #NOT_USER_ROWS} にある。
     * 表を足して消し忘れても、`SignupExpiryTest` はその表を知らないので通る。だから字面で見る。
     * （限界）消す条件（どの列で利用者を引くか）が正しいかは見ない（`SignupExpiryTest` と変異のカナリア）。
     */
    static void checkUserRows(Path schema, String schemaText, Path expiry, String expiryText, Violations v) {
        Matcher m = CREATE_TABLE.matcher(schemaText);
        while (m.find()) {
            String table = m.group(1).toLowerCase(java.util.Locale.ROOT);
            if (NOT_USER_ROWS.containsKey(table)) {
                continue;
            }
            if (!Pattern.compile("DELETE FROM " + Pattern.quote(table) + "\\b").matcher(expiryText).find()) {
                v.add(schema, lineOf(schemaText, m.start()), null, USER_ROWS,
                        "表 `" + table + "` を、" + expiry + " で消していない（利用者に結びつかない表の一覧にも無い）",
                        "利用者に結びつくなら `SignupExpiryService` の delete（持ち主のいない行が残りうるなら deleteOrphans も）に `DELETE FROM " + table
                                + "` を足し、SignupExpiryTest で確かめる。結びつかないなら DocsSyncRulesTest.NOT_USER_ROWS に理由と一緒に足す",
                        "docs/deploy.md §12／docs/harness.md §7.30");
            }
        }
    }

    @Test
    void DBの証明書を確かめるCAをコンテナに入れる() throws IOException {
        Violations v = new Violations("DocsSyncRulesTest");
        checkDbCa(DOCKERFILE, read(DOCKERFILE), DB_CA_FILE, Files.readAllBytes(DB_CA_FILE), java.time.Instant.now(), v);
        v.assertNone();
    }

    /**
     * DB の接続の `verify-full`（docs/deploy.md §4）は、Supabase の CA をコンテナの Java が信頼していないと起動で止まる。
     * `Dockerfile` は CI で作らないので字面で見る：最後の `FROM`（動かす像）の中で、`USER` を替える前に
     * CA のファイルを `COPY` して `keytool -importcert … -cacerts` で足す／そのファイルが CA の証明書で、期限まで {@link #CA_MIN_REMAINING} 以上ある。
     * `keytool` の `-file` は `COPY` の行き先と同じであること。
     * （限界）Supabase が今その CA で署名しているかは見ない（置いた後に起動できるかで分かる＝docs/deploy.md §9）。
     */
    static void checkDbCa(Path dockerfile, String dockerText, Path caFile, byte[] caBytes, java.time.Instant now, Violations v) {
        String[] lines = dockerText.split("\n", -1);
        int lastFrom = -1;
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].matches("(?i)^\\s*FROM\\s.*")) {
                lastFrom = i;
            }
        }
        int copy = -1, importLine = -1, user = -1;
        String dest = null;
        Pattern copyLine = Pattern.compile("^\\s*COPY\\s+" + Pattern.quote(caFile.toString()) + "\\s+(\\S+)\\s*$");
        for (int i = Math.max(lastFrom, 0); i < lines.length; i++) {
            String l = lines[i];
            Matcher cm = copyLine.matcher(l);
            if (copy < 0 && cm.matches()) {
                copy = i;
                dest = cm.group(1);
            }
            if (importLine < 0 && l.matches("^\\s*RUN\\s+keytool\\s+-importcert\\s.*-cacerts\\s.*")) {
                importLine = i;
            }
            if (user < 0 && l.matches("(?i)^\\s*USER\\s.*")) {
                user = i;
            }
        }
        boolean sameFile = importLine >= 0 && dest != null && lines[importLine].matches(".*\\s-file\\s+" + Pattern.quote(dest) + "(\\s.*)?$");
        if (lastFrom < 0 || copy < 0 || importLine < copy || (user >= 0 && importLine > user) || !sameFile) {
            v.add(dockerfile, lastFrom < 0 ? 1 : lastFrom + 1, null, DB_CA,
                    "動かす像（最後の `FROM`）で、DB の CA（" + caFile + "）を `COPY` して `USER` の前に `keytool -importcert … -cacerts` で足していない",
                    "`COPY " + caFile + " /tmp/db-ca.crt` と `RUN keytool -importcert -noprompt -cacerts -storepass changeit -alias … -file /tmp/db-ca.crt` を `USER app` の前に書く",
                    "docs/deploy.md §4／docs/harness.md §7.25");
        }
        try {
            java.security.cert.X509Certificate cert = (java.security.cert.X509Certificate) java.security.cert.CertificateFactory
                    .getInstance("X.509").generateCertificate(new java.io.ByteArrayInputStream(caBytes));
            if (cert.getBasicConstraints() < 0) {
                v.add(caFile, 1, null, DB_CA, "DB の CA のファイルが CA の証明書ではない", "Supabase の画面の「Download certificate」で取り直す",
                        "docs/deploy.md §4");
            }
            if (cert.getNotAfter().toInstant().isBefore(now.plus(CA_MIN_REMAINING))) {
                v.add(caFile, 1, null, DB_CA, "DB の CA の期限（" + cert.getNotAfter().toInstant() + "）まで " + CA_MIN_REMAINING.toDays() + " 日を切った",
                        "Supabase の新しい CA を確かめ、ファイルを差し替える（古い CA と並べてよい）", "docs/deploy.md §4・§7");
            }
        } catch (java.security.cert.CertificateException | ClassCastException ex) {
            v.add(caFile, 1, null, DB_CA, "DB の CA のファイルが X.509 の証明書として読めない", "Supabase の画面の「Download certificate」で取り直す",
                    "docs/deploy.md §4");
        }
    }

    /**
     * CI が記録する段（`ci/result` の `failed_steps` に出る名前）が、docs/harness.md の `harness-events` の行に
     * `` `名前` `` で書かれていること。段を足したのに docs に書き忘れると、レポートの読み手が名前の意味をたどれない。
     * 探すのは見出しが `## 2.` で始まる節の中だけ（§3.1 の規約の行を一覧とみなさない）。`--steps` は何か所あっても全部見る。
     */
    static void checkSteps(Path ci, String ciText, Path harness, String harnessText, Violations v) {
        Matcher m = CI_STEPS.matcher(ciText);
        List<Integer> found = new ArrayList<Integer>();
        List<String> groups = new ArrayList<String>();
        while (m.find()) {
            found.add(m.start());
            groups.add(m.group(1));
        }
        if (groups.isEmpty()) {
            v.add(ci, 1, null, STEPS, "`--steps \"…\"` が見つからない（段ごとの結果を記録していない）",
                    "`harness_events.py ci --steps \"名前=${{ steps.<id>.outcome }},…\"` を記録の段に書く",
                    "docs/harness.md §4（failed_steps・PR #9 Y2 案A）");
            return;
        }
        String[] lines = harnessText.split("\n", -1);
        int row = -1;
        boolean inSection2 = false;
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].startsWith("## ")) {
                inSection2 = lines[i].startsWith("## 2.");   // §2「ハーネスの部品」の中だけを探す（§3.1 の規約の行を一覧とみなさない）
            }
            if (inSection2 && lines[i].startsWith("|") && lines[i].contains("harness-events") && lines[i].contains("failed_steps")) {
                row = i;
                break;
            }
        }
        if (row < 0) {
            v.add(harness, 1, null, STEPS, "見出しが `## 2.` で始まる節の中に、`harness-events` と `failed_steps` を説明する表の行が無い",
                    "§2 の表に、CI の事象アーティファクトの行（段の名前の一覧つき）を書く。§2 の見出しを変えた・番号を振り直したなら、見出しを `## 2.` で始める",
                    "docs/harness.md §2・§4");
            return;
        }
        for (int k = 0; k < groups.size(); k++) {
            int ciLine = lineOf(ciText, found.get(k));
            for (String step : groups.get(k).split(",")) {
                String name = step.split("=", 2)[0].trim();
                if (!name.isEmpty() && !lines[row].contains("`" + name + "`")) {
                    v.add(harness, row + 1, lines[row], STEPS,
                            "CI の段 `" + name + "`（" + ci + ":" + ciLine + "）が、`failed_steps` の段の一覧に無い",
                            "この行の段の名前の一覧に `" + name + "` を足す（どの版で何の段を足したかも）",
                            "docs/harness.md §3.1（`docs/ci-steps`）・§4（failed_steps）・§7.21。reviewer が見つけていた形（PR #18）");
                }
            }
        }
    }

    /**
     * CLAUDE.md で `` `docs/X.md` `` の後に書いた版の要約（同じ行の最初の `vN.M＝`）が、その docs の先頭の版と同じこと。
     * 同じ docs を指す行が何行あっても、すべての行を見る。
     * 参照の後ろは、次の `` `docs/ `` の参照の手前までを見る（後ろの別の docs の要約を拾わない）。
     * docs の版を上げて CLAUDE.md の要約を直し忘れると、CLAUDE.md を読むエージェントが古い版を前提にする。
     *
     * @return 要約を見つけた行の数（下限の確かめに使う）
     */
    static int checkVersions(Path claude, String claudeText, Map<String, String> docs, Violations v) {
        String[] lines = claudeText.split("\n", -1);
        int seen = 0;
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
                String rest = lines[i].substring(at + ref.length());
                int next = rest.indexOf("`docs/");
                Matcher m = SUMMARY_VERSION.matcher(next < 0 ? rest : rest.substring(0, next));
                if (!m.find()) {
                    continue;
                }
                seen++;
                if (!m.group(1).equals(actual)) {
                    v.add(claude, i + 1, lines[i], VERSION,
                            ref + " の版の要約が v" + m.group(1) + " と書いてあるが、" + doc.getKey() + " の先頭の版は v" + actual,
                            "どちらが正しいかを確かめて合わせる（docs の版を上げ忘れたなら docs の先頭を、CLAUDE.md の直し忘れなら要約の版と中身を直す）",
                            "docs/harness.md §3.1（`docs/version-sync`）・§7.21。reviewer が見つけていた形（PR #4）");
                }
            }
        }
        return seen;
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

    @Test
    void reviewerの観点と観点の表がそろう() throws IOException {
        Violations v = new Violations("DocsSyncRulesTest");
        checkViewpoints(REVIEWER, read(REVIEWER), HARNESS, read(HARNESS), v);
        v.assertNone();
    }

    /**
     * reviewer の定義（`.claude/agents/harness-reviewer.md` の「## 観点」の表）と、`docs/harness.md` の §3.2 の表に、同じ観点ID が1つずつ並ぶ。
     * 観点を足しても §3.2 に書き忘れると、全体像が黙って古くなる（PR #39 の指摘 Y6 で5件抜けていた）。だから字面で見る。
     * （限界）「見ること」の文言は見ない（reviewer は詳しく、§3.2 は要約）。
     */
    static void checkViewpoints(Path reviewer, String reviewerText, Path harness, String harnessText, Violations v) {
        Map<String, Integer> inReviewer = viewpoints(reviewer, reviewerText, "(?m)^## 観点", "(?m)^## ", v);
        Map<String, Integer> inHarness = viewpoints(harness, harnessText, "(?m)^### 3\\.2 ", "(?m)^#{2,3} ", v);
        String basis = "docs/harness.md §3.2・§7.31";
        if (inReviewer == null || inHarness == null) {
            return;
        }
        inReviewer.forEach((id, line) -> {
            if (!inHarness.containsKey(id)) {
                v.add(reviewer, line, null, VIEWPOINTS, "観点 `" + id + "` が " + harness + " の §3.2 の表に無い", "§3.2 の表に `| `" + id + "` | 見ること | 今の気になる点 |` を足す", basis);
            }
        });
        inHarness.forEach((id, line) -> {
            if (!inReviewer.containsKey(id)) {
                v.add(harness, line, null, VIEWPOINTS, "観点 `" + id + "` が " + reviewer + " の観点の表に無い", "reviewer の観点の表に足すか、§3.2 から消す（やめた観点なら両方の表から消し、経緯は docs/harness.md §7 に書く）", basis);
            }
        });
    }

    /** 見出し start から次の見出し end までの表の観点ID と行番号。見出しが無い・表が空なら違反にして null。同じ ID が2度あっても違反。 */
    private static Map<String, Integer> viewpoints(Path file, String text, String start, String end, Violations v) {
        Matcher h = Pattern.compile(start).matcher(text);
        if (!h.find()) {
            v.add(file, 1, null, VIEWPOINTS, "観点の表の見出しが無い（`" + start + "`）", "見出しを戻す", "docs/harness.md §7.31");
            return null;
        }
        int from = text.indexOf('\n', h.start());
        Matcher e = Pattern.compile(end).matcher(text);
        int to = from < 0 ? text.length() : (e.find(from + 1) ? e.start() : text.length());
        Map<String, Integer> ids = new LinkedHashMap<>();
        int pos = Math.max(from, 0);
        for (String row : text.substring(pos, to).split("\n", -1)) {
            int line = lineOf(text, pos);
            pos += row.length() + 1;
            if (!row.stripLeading().startsWith("|") || TABLE_HEAD.matcher(row).find() || TABLE_RULE.matcher(row).matches()) {
                continue;   // 表の外の文・表の見出しの行・区切りの行
            }
            Matcher m = VIEWPOINT_ROW.matcher(row);
            if (!m.find()) {
                // 読めない行を黙って数えないと、書き忘れた側の行がこの形のとき見逃す（config/render-env と同じく、黙って見逃さない）
                v.add(file, line, null, VIEWPOINTS, "観点の表の行が `| `review/…` |` の形で読めない", "行頭から `| `review/名前` | 見ること |` の形で書く（やめた観点は打ち消し線で残さず、表から消す）", "docs/harness.md §7.31");
            } else if (ids.putIfAbsent(m.group(1), line) != null) {
                v.add(file, line, null, VIEWPOINTS, "観点 `" + m.group(1) + "` が同じ表に2度ある（" + ids.get(m.group(1)) + "行目）", "1行にまとめる", "docs/harness.md §7.31");
            }
        }
        if (ids.isEmpty()) {
            v.add(file, lineOf(text, h.start()), null, VIEWPOINTS, "観点の表に行が無い", "表を戻す", "docs/harness.md §7.31");
            return null;
        }
        return ids;
    }

    @Test
    void ADRは一覧と見出しがそろい_指すものが今もある() throws IOException {
        Violations v = new Violations("DocsSyncRulesTest");
        Map<String, String> adrs = new LinkedHashMap<String, String>();
        try (Stream<Path> s = Files.list(ADR_DIR)) {
            for (Path p : s.filter(p -> !p.getFileName().toString().equals("README.md") && p.toString().endsWith(".md")).sorted()
                    .collect(Collectors.toList())) {
                adrs.put(p.getFileName().toString(), read(p));
            }
        }
        Set<String> tests;
        try (Stream<Path> s = Files.walk(TEST_JAVA)) {
            tests = s.map(p -> p.getFileName().toString()).filter(n -> n.endsWith(".java")).map(n -> n.substring(0, n.length() - 5))
                    .collect(Collectors.toSet());
        }
        Map<String, String> docs = new LinkedHashMap<String, String>();
        try (Stream<Path> s = Files.list(DOCS)) {
            for (Path p : s.filter(p -> p.toString().endsWith(".md")).collect(Collectors.toList())) {
                docs.put(p.toString().replace('\\', '/'), read(p));
            }
        }
        StringBuilder env = new StringBuilder();
        for (Path p : ENV_SOURCES) {
            env.append(read(p)).append('\n');
        }
        checkAdr(ADR_DIR.resolve("README.md"), read(ADR_DIR.resolve("README.md")), adrs, tests, docs, env.toString(),
                path -> Files.exists(Paths.get(path)), v);
        if (adrs.isEmpty()) {
            v.add(ADR_DIR, 1, null, ADR, "ADR が1件も見つからない（規約が黙って何も見なくなっている）",
                    "`docs/adr/NNNN-<内容>.md` の形で置く。ADR をやめたのなら、この規約を消す（docs/harness.md §3.1）", "docs/adr/README.md");
        }
        v.assertNone();
    }

    /**
     * ADR（docs/adr/）の字面で見られる食い違い（docs/harness.md §3.1 `docs/adr-sync`・§7.29）。
     * 中身が今の振る舞いと合っているかは見ない（reviewer の `review/docs-sync`）。
     * <ul>
     * <li>ファイル名が `NNNN-<小文字・数字・->.md`。README の一覧と、ファイルが1対1。番号の重なりが無い</li>
     * <li>見出しが {@link #ADR_HEADINGS} の順にそろう</li>
     * <li>状態が「提案／採用／やめた／置き換えた（→ NNNN）」で始まり、一覧の状態も同じ言葉で始まる。置き換え先の ADR がある</li>
     * <li>指しているテストのクラス・docs の節・環境変数・ファイルが今もある（名前を変えた・節を振り直したのに ADR を直し忘れる）</li>
     * </ul>
     */
    static void checkAdr(Path readme, String readmeText, Map<String, String> adrs, Set<String> tests, Map<String, String> docs,
            String envText, java.util.function.Predicate<String> exists, Violations v) {
        String basis = "docs/adr/README.md／docs/harness.md §3.1（`docs/adr-sync`）・§7.29";
        Map<String, String> rowState = new LinkedHashMap<String, String>();
        Map<String, String> numbers = new LinkedHashMap<String, String>();
        Matcher row = ADR_ROW.matcher(readmeText);
        while (row.find()) {
            String file = row.group(2);
            int line = lineOf(readmeText, row.start());
            if (!adrs.containsKey(file)) {
                v.add(readme, line, null, ADR, "一覧の `" + file + "` が無い", "ファイル名を一覧と合わせる（ADR は消さず、状態を「やめた」にする）", basis);
            } else if (!file.startsWith(row.group(1) + "-")) {
                v.add(readme, line, null, ADR, "一覧の番号 " + row.group(1) + " と、指すファイル `" + file + "` の番号が違う", "番号とファイル名を合わせる", basis);
            }
            if (rowState.put(file, row.group(3)) != null) {
                v.add(readme, line, null, ADR, "一覧に `" + file + "` の行が2つある", "行を1つにする", basis);
            }
        }
        for (Map.Entry<String, String> e : adrs.entrySet()) {
            String file = e.getKey();
            String text = e.getValue();
            Path path = ADR_DIR.resolve(file);
            Matcher name = ADR_FILE.matcher(file);
            if (!name.matches()) {
                v.add(path, 1, null, ADR, "ファイル名が `NNNN-<小文字・数字・->.md` の形でない", "`0004-login-limit.md` のような名前にする", basis);
            } else {
                String other = numbers.put(name.group(1), file);
                if (other != null) {
                    v.add(path, 1, null, ADR, "番号 " + name.group(1) + " が `" + other + "` と重なっている", "空いている次の番号にする", basis);
                }
            }
            if (!rowState.containsKey(file)) {
                v.add(readme, 1, null, ADR, "`" + file + "` が一覧に無い", "README の一覧に `| [NNNN](" + file + ") | 判断 | 状態 |` の行を足す", basis);
            }
            String[] lines = text.split("\n", -1);
            List<String> headings = new ArrayList<String>();
            String state = null;
            for (int i = 0; i < lines.length; i++) {
                if (lines[i].startsWith("## ")) {
                    headings.add(lines[i].substring(3).trim());
                    if (lines[i].equals("## 状態")) {
                        for (int j = i + 1; j < lines.length && state == null; j++) {
                            if (!lines[j].isBlank()) {
                                state = lines[j].trim();
                            }
                        }
                    }
                }
            }
            if (!headings.equals(ADR_HEADINGS)) {
                v.add(path, 1, null, ADR, "見出し（`## `）が " + headings + " で、決まった " + ADR_HEADINGS + " と違う",
                        "決まった見出しを、この順で全部書く（書くことが無ければ「なし」と書く）", basis);
            }
            Matcher st = state == null ? null : ADR_STATE.matcher(state);
            if (st == null || !st.find()) {
                v.add(path, 1, null, ADR, "状態が「提案／採用／やめた／置き換えた（→ NNNN）」で始まっていない",
                        "`## 状態` の次の行を、その言葉で始める", basis);
            } else {
                String word = st.group(1);
                String listed = rowState.get(file);
                if (listed != null && !listed.startsWith(word)) {
                    v.add(readme, 1, null, ADR, "`" + file + "` の状態が、ADR では「" + word + "」、一覧では「" + listed + "」",
                            "一覧の状態を ADR に合わせる（置き換えたなら、古い方と新しい方の両方）", basis);
                }
                if (st.group(2) != null && adrs.keySet().stream().noneMatch(f -> f.startsWith(st.group(2) + "-"))) {
                    v.add(path, 1, null, ADR, "置き換え先の ADR " + st.group(2) + " が無い", "置き換え先の番号を直す", basis);
                }
            }
            int checks = 0;
            boolean inChecks = false;
            for (int i = 0; i < lines.length; i++) {
                String l = lines[i];
                if (l.startsWith("## ")) {
                    inChecks = l.equals("## 確かめ方");
                }
                if (inChecks && (ADR_TEST.matcher(l).find() || ADR_PATH.matcher(l).find() || ADR_SECTION.matcher(l).find())) {
                    checks++;
                }
                Matcher t = ADR_TEST.matcher(l);
                while (t.find()) {
                    if (!tests.contains(t.group(1))) {
                        v.add(path, i + 1, l, ADR, "テスト `" + t.group(1) + "` が src/test に無い", "名前を変えた・消したなら、ADR の名前を今のテストに直す", basis);
                    }
                }
                Matcher sec = ADR_SECTION.matcher(l);
                while (sec.find()) {
                    String doc = docs.get(sec.group(1));
                    if (doc == null) {
                        v.add(path, i + 1, l, ADR, "`" + sec.group(1) + "` が無い", "docs の場所を直す", basis);
                        continue;
                    }
                    for (String n : sec.group(2).split("・")) {
                        String num = n.replace("§", "").trim();
                        if (!num.isEmpty() && !Pattern.compile("(?m)^#{2,4} " + Pattern.quote(num) + "\\.?\\s").matcher(doc).find()) {
                            v.add(path, i + 1, l, ADR, "`" + sec.group(1) + "` に §" + num + " の見出しが無い", "節を振り直したなら、ADR の節の番号を直す", basis);
                        }
                    }
                }
                Matcher en = ADR_ENV.matcher(l);
                while (en.find()) {
                    if (!Pattern.compile("(?<![A-Z0-9_])" + Pattern.quote(en.group(1)) + "(?![A-Z0-9_])").matcher(envText).find()) {
                        v.add(path, i + 1, l, ADR, "環境変数 `" + en.group(1) + "` が `.env.example`・`render.yaml`・既定の properties のどれにも無い",
                                "名前を変えたなら ADR を直す。消したなら、新しい ADR で判断を足す", basis);
                    }
                }
                Matcher fp = ADR_PATH.matcher(l);
                while (fp.find()) {
                    if (!exists.test(fp.group(1))) {
                        v.add(path, i + 1, l, ADR, "ファイル `" + fp.group(1) + "` が無い", "動かした・消したなら、ADR の場所を直す", basis);
                    }
                }
            }
            if (checks == 0) {
                v.add(path, 1, null, ADR, "「確かめ方」に、読めるテスト・ファイル・docs の節の参照が1つも無い（書き方がずれて、規約が黙って何も見なくなっている）",
                        "テストは `` `XxxTest` ``、ファイルは `` `dir/file.ext` ``、節は `` `docs/X.md` §N `` の形で書く", basis);
            }
        }
    }

    // ---- カナリア（見本。記録しない） ----

    private static final String CI_SAMPLE = "      - run: python3 x.py ci --steps \"verify=${{ a }},e2e=${{ b }}\"\n";
    private static final String ROW = "| CI の事象アーティファクト `harness-events` | 落ちた段 `failed_steps`（`verify`・`e2e`） |\n";
    private static final String HARNESS_ROW = "## 2. 部品\n\n" + ROW + "\n## 3. 規約\n";

    private static final String RENDER_SAMPLE = "    envVars:\n"
            + "      # コメント\n"
            + "      - key: FORWARD_HEADERS_STRATEGY\n        value: native\n"
            + "      - key: CLIENT_IP_HEADER\n        value: CF-Connecting-IP\n"
            + "      - key: DB_PASSWORD\n        sync: false\n"
            + "      - key: OIDC_CLIENT_SECRET\n        generateValue: true\n"
            + "      - key: NODE_VERSION\n        value: \"22\"\n";

    private static List<String> renderHits(String yaml) {
        Violations v = new Violations("DocsSyncRulesTest", false);
        checkRender(RENDER_YAML, yaml, v);
        return v.ruleIds();
    }

    private static final String SCHEMA_SAMPLE = "CREATE TABLE IF NOT EXISTS users (\n  id int\n);\ncreate table if not exists user_credentials (\n);\n";
    private static final String PG_SAMPLE = "-- コメント\nALTER TABLE users ENABLE ROW LEVEL SECURITY;\nALTER TABLE user_credentials ENABLE ROW LEVEL SECURITY;\n";
    private static final String PROPS_SAMPLE = "spring.sql.init.platform=postgresql\n"
            + "spring.sql.init.schema-locations=classpath:schema.sql,optional:classpath:schema-${spring.sql.init.platform}.sql\n";

    private static List<String> rlsHits(String schema, String pg, String props) {
        Violations v = new Violations("DocsSyncRulesTest", false);
        checkRls(SCHEMA, schema, SCHEMA_PG, pg, MAIN_PROPERTIES, props, v);
        return v.ruleIds();
    }

    private static List<String> userRowHits(String schema, String expiry) {
        Violations v = new Violations("DocsSyncRulesTest", false);
        checkUserRows(SCHEMA, schema, EXPIRY, expiry, v);
        return v.ruleIds();
    }

    @Test
    void 利用者に結びつく表をどれも消していれば当たらない() {
        String expiry = "jdbc.update(\"DELETE FROM users WHERE id = ?\");\njdbc.update(\"DELETE FROM user_credentials WHERE x\");";
        assertThat(userRowHits(SCHEMA_SAMPLE + "CREATE TABLE IF NOT EXISTS oauth2_registered_client (\n);\n", expiry)).isEmpty();
    }

    @Test
    void 表を足して消し忘れれば当たる() {
        String expiry = "jdbc.update(\"DELETE FROM users WHERE id = ?\");\njdbc.update(\"DELETE FROM user_credentials WHERE x\");";
        // 表を足して消し忘れる
        assertThat(userRowHits(SCHEMA_SAMPLE + "CREATE TABLE IF NOT EXISTS user_notes (\n);\n", expiry)).containsExactly(USER_ROWS);
        // 名前が前だけ同じ表（users を消していても users_x は別）
        assertThat(userRowHits(SCHEMA_SAMPLE + "CREATE TABLE IF NOT EXISTS users_x (\n);\n", expiry)).containsExactly(USER_ROWS);
        // 名前が出てくるだけ（SELECT）では消したことにしない
        assertThat(userRowHits(SCHEMA_SAMPLE, expiry.replace("DELETE FROM user_credentials", "SELECT id FROM user_credentials"))).containsExactly(USER_ROWS);
    }

    @Test
    void 全部の表のRLSを有効にしていれば当たらない() {
        assertThat(rlsHits(SCHEMA_SAMPLE, PG_SAMPLE, PROPS_SAMPLE)).isEmpty();
    }

    @Test
    void RLSの書き忘れや流す設定の欠けがあれば当たる() {
        // 表を足して書き忘れる（小文字の create table も表とみなす）
        assertThat(rlsHits(SCHEMA_SAMPLE, PG_SAMPLE.replace("ALTER TABLE user_credentials ENABLE ROW LEVEL SECURITY;\n", ""), PROPS_SAMPLE))
                .containsExactly(RLS);
        // 名前が前だけ同じ表（users と users_x）を取り違えない
        assertThat(rlsHits(SCHEMA_SAMPLE + "CREATE TABLE IF NOT EXISTS users_x (\n);\n", PG_SAMPLE, PROPS_SAMPLE)).containsExactly(RLS);
        // コメントにしただけ
        assertThat(rlsHits(SCHEMA_SAMPLE, PG_SAMPLE.replace("ALTER TABLE users", "-- ALTER TABLE users"), PROPS_SAMPLE)).containsExactly(RLS);
        assertThat(rlsHits(SCHEMA_SAMPLE, PG_SAMPLE, PROPS_SAMPLE.replace("spring.sql.init.platform=postgresql\n", ""))).containsExactly(RLS);
        // Spring の既定の順番（platform の SQL が先）に戻す・platform の SQL を読まない
        assertThat(rlsHits(SCHEMA_SAMPLE, PG_SAMPLE, PROPS_SAMPLE.replaceAll("schema-locations=.*", "schema-locations=classpath:schema-postgresql.sql,classpath:schema.sql")))
                .containsExactly(RLS);
        assertThat(rlsHits(SCHEMA_SAMPLE, PG_SAMPLE, PROPS_SAMPLE.replaceAll("schema-locations=.*", "schema-locations=classpath:schema.sql")))
                .containsExactly(RLS);
    }

    @Test
    void renderyamlの決めた形なら当たらない() {
        assertThat(renderHits(RENDER_SAMPLE)).isEmpty();
    }

    @Test
    void renderyamlに秘密の値や入れ方の無い環境変数があれば当たる() {
        assertThat(renderHits(RENDER_SAMPLE.replace("DB_PASSWORD\n        sync: false", "DB_PASSWORD\n        value: hunter2")))
                .containsExactly(RENDER);
        assertThat(renderHits(RENDER_SAMPLE + "      - key: JWT_SIGNING_KEY\n")).containsExactly(RENDER);
        // sync: true（値をファイルから取る）は画面で入れる形ではない
        assertThat(renderHits(RENDER_SAMPLE.replace("sync: false", "sync: true"))).containsExactly(RENDER);
        // 字面で読めない書き方は、黙って見逃さずに当たる（行末のコメント・key が先頭でない・dash の後の空白が2つ・1行の形）
        assertThat(renderHits(RENDER_SAMPLE.replace("- key: DB_PASSWORD\n", "- key: DB_PASSWORD  # 秘密\n"))).containsExactly(RENDER);
        assertThat(renderHits(RENDER_SAMPLE + "      - value: hunter2\n        key: JWT_SIGNING_KEY\n")).contains(RENDER);
        assertThat(renderHits(RENDER_SAMPLE.replace("- key: DB_PASSWORD", "-   key: DB_PASSWORD"))).containsExactly(RENDER);
        assertThat(renderHits(RENDER_SAMPLE + "      - { key: JWT_SIGNING_KEY, value: x }\n")).containsExactly(RENDER);
    }

    @Test
    void renderyamlでプロキシのヘッダーを信じていなければ当たる() {
        assertThat(renderHits(RENDER_SAMPLE.replace("value: native", "value: none"))).containsExactly(RENDER);
        assertThat(renderHits(RENDER_SAMPLE.replace("      - key: FORWARD_HEADERS_STRATEGY\n        value: native\n", "")))
                .containsExactly(RENDER);
    }

    private static List<String> clientIpHits(String props) {
        Violations v = new Violations("DocsSyncRulesTest", false);
        checkClientIpProperty(MAIN_PROPERTIES, props, v);
        return v.ruleIds();
    }

    @Test
    void 送り元のヘッダーの設定の行が無いか既定が空でなければ当たる() {
        String line = "server.tomcat.remoteip.remote-ip-header=${CLIENT_IP_HEADER:}\n";
        assertThat(clientIpHits("a=b\n" + line)).isEmpty();
        assertThat(clientIpHits("a=b\n# " + line)).containsExactly(RENDER);
        assertThat(clientIpHits("a=b\n")).containsExactly(RENDER);
        assertThat(clientIpHits(line.replace("${CLIENT_IP_HEADER:}", "${CLIENT_IP_HEADER:X-Forwarded-For}"))).containsExactly(RENDER);
    }

    @Test
    void renderyamlで送り元のヘッダーがCloudflareのものでなければ当たる() {
        assertThat(renderHits(RENDER_SAMPLE.replace("value: CF-Connecting-IP", "value: X-Forwarded-For"))).containsExactly(RENDER);
        assertThat(renderHits(RENDER_SAMPLE.replace("      - key: CLIENT_IP_HEADER\n        value: CF-Connecting-IP\n", "")))
                .containsExactly(RENDER);
    }

    private static final String DOCKER_SAMPLE = "FROM eclipse-temurin:17-jdk AS build\n"
            + "RUN build\n"
            + "FROM eclipse-temurin:17-jre\n"
            + "COPY --from=build /app.jar /app/app.jar\n"
            + "COPY src/main/docker/supabase-root-2021.crt /tmp/db-ca.crt\n"
            + "RUN keytool -importcert -noprompt -cacerts -storepass changeit -alias supabase-root-2021 -file /tmp/db-ca.crt && rm /tmp/db-ca.crt\n"
            + "USER app\n"
            + "ENTRYPOINT [\"java\"]\n";

    private static List<String> caHits(String docker, java.time.Instant now) throws IOException {
        Violations v = new Violations("DocsSyncRulesTest", false);
        checkDbCa(DOCKERFILE, docker, DB_CA_FILE, Files.readAllBytes(DB_CA_FILE), now, v);
        return v.ruleIds();
    }

    @Test
    void DBのCAを動かす像にUSERの前で足していれば当たらない() throws IOException {
        assertThat(caHits(DOCKER_SAMPLE, java.time.Instant.parse("2026-12-29T00:00:00Z"))).isEmpty();
    }

    @Test
    void DBのCAを足していないか足す場所が違えば当たる() throws IOException {
        java.time.Instant now = java.time.Instant.parse("2026-12-29T00:00:00Z");
        // 足す行が無い
        assertThat(caHits(DOCKER_SAMPLE.replaceAll("RUN keytool[^\n]*\n", ""), now)).containsExactly(DB_CA);
        // COPY が無い
        assertThat(caHits(DOCKER_SAMPLE.replaceAll("COPY src/main/docker[^\n]*\n", ""), now)).containsExactly(DB_CA);
        // USER を替えた後（権限が無く失敗する）
        assertThat(caHits(DOCKER_SAMPLE.replace("USER app\n", "").replace("COPY src/main", "USER app\nCOPY src/main"), now))
                .containsExactly(DB_CA);
        // build の像にだけ足した（動かす像には無い）
        String inBuild = DOCKER_SAMPLE.replace("RUN build\n", DOCKER_SAMPLE.split("\n")[4] + "\n" + DOCKER_SAMPLE.split("\n")[5] + "\n")
                .replaceAll("(?m)^(COPY src/main/docker[^\n]*\n)(RUN keytool[^\n]*\n)(USER)", "$3");
        assertThat(caHits(inBuild, now)).containsExactly(DB_CA);
    }

    private static final String LEAF_CERT = "-----BEGIN CERTIFICATE-----\nMIIBgzCCASigAwIBAgIUFZk7p1uYmU/TupiqXFxPtKD27v8wCgYIKoZIzj0EAwIw\nFzEVMBMGA1UEAwwMbGVhZi5leGFtcGxlMCAXDTI2MTIyOTAxNTU0MFoYDzIxMjYx\nMjA1MDE1NTQwWjAXMRUwEwYDVQQDDAxsZWFmLmV4YW1wbGUwWTATBgcqhkjOPQIB\nBggqhkjOPQMBBwNCAATio+rW1ABqLqJNg8+BPFgqPDgcIq5W2YFsOayE7DK7egZs\nUBWvi8pOG4C/9QlQqEnGEJ8bZ0XKvF7tf2ycZ+1eo1AwTjAdBgNVHQ4EFgQUpj69\nDd0ev7PKhaL2YmJpzo+IwJIwHwYDVR0jBBgwFoAUpj69Dd0ev7PKhaL2YmJpzo+I\nwJIwDAYDVR0TAQH/BAIwADAKBggqhkjOPQQDAgNJADBGAiEAm4NZnwnFCZmuTAhb\nGhFGQzfcRqeBuJ13NyVa9KnIKf0CIQCZ8ybMNVckp4Aul8NrauSV3ZmUiNecaF5x\nygkV6BkfEg==\n-----END CERTIFICATE-----\n";

    @Test
    void DBのCAの行の順番やファイルが違えば当たる() throws IOException {
        java.time.Instant now = java.time.Instant.parse("2026-12-29T00:00:00Z");
        String[] l = DOCKER_SAMPLE.split("\n");
        // keytool が COPY より前
        assertThat(caHits(DOCKER_SAMPLE.replace(l[4] + "\n" + l[5] + "\n", l[5] + "\n" + l[4] + "\n"), now)).containsExactly(DB_CA);
        // keytool の -file が COPY の行き先と違う（像を作るところで失敗する）
        assertThat(caHits(DOCKER_SAMPLE.replace("-file /tmp/db-ca.crt", "-file /tmp/other.crt"), now)).containsExactly(DB_CA);
    }

    @Test
    void DBのCAのファイルがCAでないか読めなければ当たる() {
        java.time.Instant now = java.time.Instant.parse("2026-12-29T00:00:00Z");
        // 見本そのものが「読める・CA でない」ことを先に確かめる（ルールID だけでは、どの枝で当たったか分からない＝reviewer 2周目 R1）
        try {
            java.security.cert.X509Certificate sample = (java.security.cert.X509Certificate) java.security.cert.CertificateFactory
                    .getInstance("X.509").generateCertificate(new java.io.ByteArrayInputStream(LEAF_CERT.getBytes(StandardCharsets.US_ASCII)));
            assertThat(sample.getBasicConstraints()).isEqualTo(-1);
        } catch (java.security.cert.CertificateException ex) {
            throw new AssertionError("見本の証明書が読めない", ex);
        }
        Violations leaf = new Violations("DocsSyncRulesTest", false);
        checkDbCa(DOCKERFILE, DOCKER_SAMPLE, DB_CA_FILE, LEAF_CERT.getBytes(StandardCharsets.US_ASCII), now, leaf);
        assertThat(leaf.ruleIds()).containsExactly(DB_CA);
        Violations junk = new Violations("DocsSyncRulesTest", false);
        checkDbCa(DOCKERFILE, DOCKER_SAMPLE, DB_CA_FILE, "not a certificate".getBytes(StandardCharsets.US_ASCII), now, junk);
        assertThat(junk.ruleIds()).containsExactly(DB_CA);
    }

    @Test
    void DBのCAの期限が近づけば当たる() throws IOException {
        assertThat(caHits(DOCKER_SAMPLE, java.time.Instant.parse("2030-12-01T00:00:00Z"))).containsExactly(DB_CA);
    }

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
        assertThat(stepHits(CI_SAMPLE, "## 2. 部品\n\n| ほかの行 | `verify`・`e2e` |\n")).containsExactly(STEPS);
        // §2 の外（§3.1 の規約の行など）にある行は、段の一覧とみなさない
        assertThat(stepHits(CI_SAMPLE, "## 2. 部品\n\n## 3. 規約\n\n" + ROW)).containsExactly(STEPS);
    }

    @Test
    void 記録の段が2か所あれば両方見る() {
        String two = CI_SAMPLE + "      - run: python3 x.py ci --steps \"verify=${{ c }},hooks=${{ d }}\"\n";
        assertThat(stepHits(two, HARNESS_ROW)).containsExactly(STEPS);
        assertThat(stepHits(two, HARNESS_ROW.replace("`e2e`）", "`e2e`・`hooks`）"))).isEmpty();
    }

    @Test
    void 版がそろっていれば当たらない() {
        assertThat(versionHits("- `docs/x.md` — 中身（v0.4＝要約）\n", "# X\n\nv0.4（2026-12-26）\n")).isEmpty();
        // 最初の `vN.M＝` を取る（後ろの過去の版の話に引っぱられない）
        assertThat(versionHits("- `docs/x.md`（v0.4＝今。v0.3＝前）\n", "# X\n\n> 版 v0.4\n")).isEmpty();
        // 節の版の注記・ライブラリの版は要約ではない
        assertThat(versionHits("- `docs/x.md` §7.11（v0.17）・oidc-client-ts v3.2\n", "# X\n\n> 版 v0.4\n")).isEmpty();
        assertThat(versionHits("- `docs/x.md` — 中身\n", "# X\n\n> 版 v0.4\n")).isEmpty();          // 版を書いていない行は見ない
        assertThat(versionHits("- `docs/x.md`（v0.1＝要約）\n", "# X\n\n本文だけ\n")).isEmpty();          // 版の無い docs は見ない
        assertThat(versionHits("- `docs/xy.md`（v0.1＝要約）\n", "# X\n\n> 版 v0.4\n")).isEmpty();         // 別の docs
        // 先頭の数行に版が無い docs は、本文の途中の vN.M を版とみなさない
        assertThat(versionHits("- `docs/x.md`（v0.1＝要約）\n", "# X\n\n" + "本文\n".repeat(10) + "v0.9 の話\n")).isEmpty();
    }

    @Test
    void 版が食い違えば当たる() {
        assertThat(versionHits("全体像は `docs/x.md`（v0.3＝要約）。\n", "# X\n\n> 版 v0.4（新しい）／← v0.3\n"))
                .containsExactly(VERSION);
        // 同じ docs を指す行が何行あっても全部見る（最初の行は版なし・2行目が食い違う）
        assertThat(versionHits("- `docs/x.md` — 中身\n全体像は `docs/x.md`（v0.3＝要約）。\n", "# X\n\n> 版 v0.4\n"))
                .containsExactly(VERSION);
        // 同じ行で後ろに別の docs があっても、その docs の要約を前の docs の要約とみなさない
        assertThat(versionHits("- `docs/x.md` と `docs/y.md`（v0.3＝要約）\n", "# X\n\n> 版 v0.4\n")).isEmpty();
        // 参照の後ろの最初の要約を取る（後ろの要約に合っていても、最初が食い違えば当たる）
        assertThat(versionHits("- `docs/x.md`（v0.3＝要約）・v0.4＝別\n", "# X\n\n> 版 v0.4\n")).containsExactly(VERSION);
        // 本文の版は先頭の版（下の履歴の v0.9 に引っぱられない）
        assertThat(versionHits("`docs/x.md`（v0.9＝要約）\n", "# X\n\n> 版 v0.4\n\n" + "本文\n".repeat(10) + "v0.9 の話\n"))
                .containsExactly(VERSION);
    }

    @Test
    void 要約を見つけた行の数を返す() {
        Map<String, String> docs = new LinkedHashMap<String, String>();
        docs.put("docs/x.md", "# X\n\n> 版 v0.4\n");
        Violations v = new Violations("DocsSyncRulesTest", false);
        // 要約の形（v0.4＝）だけを数える。`＝` を落とした行・版の無い行は数えない
        assertThat(checkVersions(CLAUDE, "`docs/x.md`（v0.4＝a）\n`docs/x.md`（v0.4 で a）\n`docs/x.md`\n`docs/x.md`（v0.4＝b）\n", docs, v))
                .isEqualTo(2);
    }

    @Test
    void 先頭の版はheaderVersionで読む() {
        List<String> got = new ArrayList<String>();
        got.add(headerVersion("# T\n\n> 版 v0.26（x）／← v0.25\n"));
        got.add(headerVersion("# T\n\nv0.4（2026）\n"));
        got.add(headerVersion("# T\n\n本文\n"));
        assertThat(got).containsExactly("0.26", "0.4", null);
    }

    private static final String ADR_README = "| 番号 | 判断 | 状態 |\n|---|---|---|\n| [0001](0001-a.md) | 判断 | 採用（2026-12-29） |\n";
    private static final String ADR_SAMPLE = "# 0001 a\n\n## 状態\n\n採用（2026-12-29 利用者）\n\n## 背景\n\nx\n\n## 決めたこと\n\n"
            + "`SIGNUP_ENABLED=false` で閉じる\n\n## 比べた案\n\nx\n\n## 結果\n\nx\n\n## 確かめ方\n\n- `SignupTest`・`e2e/tests/a.spec.js`\n\n"
            + "## 関連\n\n- `docs/deploy.md` §1・§10.2\n";
    private static final Map<String, String> ADR_DOCS = Map.of("docs/deploy.md", "# d\n\n## 1. 判断\n\n### 10.2 確かめ\n");

    private static List<String> adrHits(String readme, Map<String, String> adrs) {
        Violations v = new Violations("DocsSyncRulesTest", false);
        checkAdr(Paths.get("docs/adr/README.md"), readme, adrs, Set.of("SignupTest"), ADR_DOCS, "SIGNUP_ENABLED=true\n",
                p -> Set.of("e2e/tests/a.spec.js", "docs/deploy.md").contains(p), v);
        return v.ruleIds();
    }

    private static final String REVIEWER_SAMPLE = "# r\n\n## 観点\n\n| 観点ID | 見ること |\n|---|---|\n| `review/a` | x |\n| `review/b` | y |\n\n"
            + "`[review/other]` は表の外\n\n## 報告の形式\n\n| `review/c` | 表の外の節 |\n";
    private static final String HARNESS_SAMPLE = "## 3. 規約\n\n### 3.2 推論系\n\n| 観点ID | 見ること | 今 |\n|---|---|---|\n| `review/b` | y | — |\n| `review/a` | x | — |\n\n"
            + "## 4. 判断表\n\n| `review/d` | 表の外の節 |\n";

    private static List<String> viewpointHits(String reviewer, String harness) {
        Violations v = new Violations("DocsSyncRulesTest", false);
        checkViewpoints(REVIEWER, reviewer, HARNESS, harness, v);
        return v.ruleIds();
    }

    @Test
    void reviewerの観点と表がそろっていれば当たらない() {
        // 並びの順は問わない。表の外の節に書いた ID は数えない
        assertThat(viewpointHits(REVIEWER_SAMPLE, HARNESS_SAMPLE)).isEmpty();
    }

    @Test
    void reviewerの観点と表がずれれば当たる() {
        // reviewer にだけある（§3.2 に書き忘れ）
        assertThat(viewpointHits(REVIEWER_SAMPLE.replace("| `review/b` | y |\n", "| `review/b` | y |\n| `review/e` | z |\n"), HARNESS_SAMPLE))
                .containsExactly(VIEWPOINTS);
        // §3.2 にだけある
        assertThat(viewpointHits(REVIEWER_SAMPLE, HARNESS_SAMPLE.replace("| `review/a` | x | — |\n", "| `review/a` | x | — |\n| `review/e` | z | — |\n")))
                .containsExactly(VIEWPOINTS);
        // 形の崩れた ID（大文字・_ を含む）も1つの観点として数える（数えないと、書き違えが見逃される）
        assertThat(viewpointHits(REVIEWER_SAMPLE.replace("| `review/b` | y |\n", "| `review/B_x` | y |\n"), HARNESS_SAMPLE)).containsExactly(VIEWPOINTS, VIEWPOINTS);
        // 同じ表に2度
        assertThat(viewpointHits(REVIEWER_SAMPLE.replace("| `review/b` | y |\n", "| `review/b` | y |\n| `review/a` | x2 |\n"), HARNESS_SAMPLE))
                .containsExactly(VIEWPOINTS);
        // 見出しが無い（どちらの側でも）
        assertThat(viewpointHits(REVIEWER_SAMPLE, HARNESS_SAMPLE.replace("### 3.2 推論系", "### 3.9 推論系"))).containsExactly(VIEWPOINTS);
        assertThat(viewpointHits(REVIEWER_SAMPLE.replace("## 観点", "## 見るところ"), HARNESS_SAMPLE)).containsExactly(VIEWPOINTS);
        // 表が空
        assertThat(viewpointHits(REVIEWER_SAMPLE, HARNESS_SAMPLE.replace("| `review/b` | y | — |\n| `review/a` | x | — |\n", ""))).containsExactly(VIEWPOINTS);
        // 読めない行（空白が無い・2つ・バッククォート無し・打ち消し線・太字・字下げ）は、黙って数えずに見逃さない
        for (String bad : new String[] {"|`review/a`| x |", "|  `review/a` | x |", "| review/a | x |", "| ~~`review/a`~~ | x |", "| **`review/a`** | x |", "  | `review/a` | x |"}) {
            // 読めない行（1件）と、読めなかったので §3.2 にだけあることになった review/a（1件）
            assertThat(viewpointHits(REVIEWER_SAMPLE.replace("| `review/a` | x |", bad), HARNESS_SAMPLE)).as(bad).containsExactly(VIEWPOINTS, VIEWPOINTS);
        }
        // 片方の表にだけある観点の行が崩れている（読めない行を当てなければ、黙って見逃す形）
        assertThat(viewpointHits(REVIEWER_SAMPLE.replace("| `review/b` | y |\n", "| `review/b` | y |\n|`review/e`| z |\n"), HARNESS_SAMPLE))
                .containsExactly(VIEWPOINTS);
        // 見ることの文に「観点ID」とある観点を、片方にだけ足す（見出しとして飛ばさない）
        assertThat(viewpointHits(REVIEWER_SAMPLE.replace("| `review/b` | y |\n", "| `review/b` | y |\n| `review/e` | 観点ID の付け方 |\n"), HARNESS_SAMPLE))
                .containsExactly(VIEWPOINTS);
    }

    @Test
    void ADRがそろっていれば当たらない() {
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE))).isEmpty();
        // 置き換えた ADR と、置き換え先
        String old = ADR_SAMPLE.replace("採用（2026-12-29 利用者）", "置き換えた（→ 0002）");
        String readme = ADR_README.replace("採用（2026-12-29）", "置き換えた（→ 0002）") + "| [0002](0002-b.md) | 判断 | 採用 |\n";
        assertThat(adrHits(readme, new java.util.TreeMap<String, String>(Map.of("0001-a.md", old, "0002-b.md", ADR_SAMPLE)))).isEmpty();
    }

    @Test
    void ADRの一覧や見出しや状態が崩れれば当たる() {
        // 一覧に無い・一覧にあってファイルが無い・名前の形が違う
        assertThat(adrHits("| 番号 | 判断 | 状態 |\n", Map.of("0001-a.md", ADR_SAMPLE))).containsExactly(ADR);
        assertThat(adrHits(ADR_README + "| [0002](0002-b.md) | 判断 | 採用 |\n", Map.of("0001-a.md", ADR_SAMPLE))).containsExactly(ADR);
        assertThat(adrHits(ADR_README.replace("0001-a.md", "0001-A.md"), Map.of("0001-A.md", ADR_SAMPLE))).containsExactly(ADR);
        assertThat(adrHits(ADR_README.replace("[0001]", "[0002]"), Map.of("0001-a.md", ADR_SAMPLE))).containsExactly(ADR);
        // 見出しが欠ける・順番が違う
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("## 比べた案\n\nx\n\n", "")))).containsExactly(ADR);
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("## 背景", "## 背景X")))).containsExactly(ADR);
        // 状態の言葉が違う・一覧と食い違う・置き換え先が無い
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("採用（2026", "決定（2026")))).contains(ADR);
        assertThat(adrHits(ADR_README.replace("採用（2026-12-29）", "提案"), Map.of("0001-a.md", ADR_SAMPLE))).containsExactly(ADR);
        String replaced = ADR_SAMPLE.replace("採用（2026-12-29 利用者）", "置き換えた（→ 0009）");
        assertThat(adrHits(ADR_README.replace("採用（2026-12-29）", "置き換えた（→ 0009）"), Map.of("0001-a.md", replaced))).containsExactly(ADR);
    }

    @Test
    void ADRの番号の重なりや見出しの入れ替えや一覧の同じ行も当たる() {
        Map<String, String> two = new java.util.TreeMap<String, String>(Map.of("0001-a.md", ADR_SAMPLE, "0001-b.md", ADR_SAMPLE));
        Violations v = new Violations("DocsSyncRulesTest", false);
        checkAdr(Paths.get("docs/adr/README.md"), ADR_README + "| [0001](0001-b.md) | 判断 | 採用 |\n", two, Set.of("SignupTest"), ADR_DOCS,
                "SIGNUP_ENABLED=true\n", p -> Set.of("e2e/tests/a.spec.js", "docs/deploy.md").contains(p), v);
        assertThat(v.ruleIds()).containsExactly(ADR);
        org.assertj.core.api.Assertions.assertThatThrownBy(v::assertNone).as("相手のファイルを名指しする")
                .hasMessageContaining("`0001-a.md` と重なっている");
        // 見出しの順番の入れ替え
        String swapped = ADR_SAMPLE.replace("## 背景\n\nx\n\n## 決めたこと\n\n", "## 決めたこと\n\n").replace("## 比べた案", "## 背景\n\nx\n\n## 比べた案");
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", swapped))).containsExactly(ADR);
        // 一覧の同じ行が2つ
        assertThat(adrHits(ADR_README + ADR_README.split("\n")[2] + "\n", Map.of("0001-a.md", ADR_SAMPLE))).containsExactly(ADR);
        // 確かめ方の参照が1つも読めない（書き方がずれた）
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("- `SignupTest`・`e2e/tests/a.spec.js`", "- SignupTest")))).containsExactly(ADR);
        // テストのメソッドまで書いた形も読む
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("`SignupTest`", "`SignupTest#登録できる`")))).isEmpty();
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("`SignupTest`", "`SignupOldTest#登録できる`")))).containsExactly(ADR);
    }

    @Test
    void ADRが指すテストや節や環境変数やファイルが無ければ当たる() {
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("`SignupTest`", "`SignupOldTest`")))).containsExactly(ADR);
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("§10.2", "§10.3")))).containsExactly(ADR);
        // 前だけ同じ節（§1 と §10）を取り違えない
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("§1・", "§10・")))).containsExactly(ADR);
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("`docs/deploy.md`", "`docs/deploy2.md`")))).contains(ADR);
        // 前だけ同じ名前（SIGNUP_ENABLED と SIGNUP_ENABLE）を取り違えない
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("SIGNUP_ENABLED=false", "SIGNUP_ENABLE")))).containsExactly(ADR);
        assertThat(adrHits(ADR_README, Map.of("0001-a.md", ADR_SAMPLE.replace("a.spec.js", "b.spec.js")))).containsExactly(ADR);
    }
}
