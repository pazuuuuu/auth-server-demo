package com.example.authserver.rules;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 認証・認可の規約（計算系センサー）。設計と各ルールの根拠は docs/harness.md §3.1。
 *
 * <p>字面で判定する。1ファイル分の行を受け取って {@link Violations} に積むだけにしてあるので、
 * 本物のツリー（{@code AuthRulesTest}）にも、わざと違反させた見本（{@code CanaryRulesTest}）にも同じものを当てられる。
 * ルールを書き換えて事実上無効にしても、カナリアが落ちて気づける。</p>
 */
final class AuthRules {

    private AuthRules() {
    }

    private static final String DOC = "docs/harness.md §3.1";

    private static final Pattern NOOP = Pattern.compile("\\{noop\\}");
    private static final Pattern SECRET_CALL = Pattern.compile(
            "\\b(clientSecret|encode|password|secret)\\s*\\(\\s*\"[^\"]+\"");
    private static final Pattern SECRET_ASSIGN = Pattern.compile(
            "(?i)\\b(password|passwd|secret|client_?secret)\\s*=\\s*\"[^\"]+\"");
    private static final Pattern STDOUT = Pattern.compile("\\bSystem\\.(out|err)\\.");
    private static final Pattern LOG_CALL = Pattern.compile(
            "\\b(log|logger|LOG|LOGGER)\\.(trace|debug|info|warn|error)\\s*\\(");
    private static final Pattern SENSITIVE_IDENT = Pattern.compile(
            "(?i)\\b\\w*(token|password|secret|link|credential)\\w*\\b");
    private static final Pattern CLIENT_BUILD = Pattern.compile("RegisteredClient\\.(withId|from)\\s*\\(");
    private static final Pattern REDIRECT = Pattern.compile(
            "\\b(redirectUri|postLogoutRedirectUri)\\s*\\(\\s*\"([^\"]*)\"");
    private static final Pattern GRANT = Pattern.compile(
            "AuthorizationGrantType\\.(IMPLICIT|PASSWORD)\\b|new\\s+AuthorizationGrantType\\s*\\(\\s*\"(implicit|password)\"");
    // 複数行にまたがる書き方もあるので、csrf( を含む行から最大4行をつないで当てる
    private static final Pattern CSRF_OFF = Pattern.compile(
            "csrf\\s*\\(\\s*\\)\\s*\\.\\s*disable\\s*\\("
                    + "|csrf\\s*\\(\\s*\\w*Configurer\\s*::\\s*disable"
                    + "|csrf\\s*\\(\\s*\\(?\\s*\\w+\\s*\\)?\\s*->\\s*\\w+\\s*\\.\\s*disable\\s*\\("
                    + "|ignoringRequestMatchers\\s*\\(");
    // クリックジャッキングの守り（X-Frame-Options）を外す書き方。headers 全体を外す・既定の見出しをまとめて外すのも同じ。
    // 複数行は csrf と同じくつないで当てる（1つの違反を2行で数えないよう、当たったらつないだ範囲は飛ばす）
    private static final String LAMBDA_DISABLE = "\\(?\\s*(?:[\\w.<>]+\\s+)?\\w+\\s*\\)?\\s*->\\s*\\{?\\s*\\w+\\s*\\.\\s*disable\\s*\\(";
    private static final Pattern FRAME_OFF = Pattern.compile(
            "(frameOptions|headers)\\s*\\(\\s*[\\w.]*Config\\w*\\s*::\\s*disable"
                    + "|(frameOptions|headers)\\s*\\(\\s*" + LAMBDA_DISABLE
                    + "|(frameOptions|headers)\\s*\\(\\s*\\)\\s*\\.\\s*disable\\s*\\("
                    + "|defaultsDisabled\\s*\\(");
    private static final Pattern IMPORT = Pattern.compile("^import\\s+com\\.example\\.authserver\\.(\\w+)\\.");
    private static final Pattern DDL = Pattern.compile("^spring\\.jpa\\.hibernate\\.ddl-auto\\s*=\\s*(update|create|create-drop)\\s*$");
    private static final Pattern SHOW_SQL = Pattern.compile("^spring\\.jpa\\.show-sql\\s*=\\s*true\\s*$");
    private static final Pattern LOG_LEVEL = Pattern.compile("(?i)^logging\\.level\\.[^=]*=\\s*(debug|trace)\\s*$");
    private static final Pattern PROP_SECRET = Pattern.compile("(?i)^([^=#]*(password|secret)[^=]*)=(.*)$");
    private static final Pattern PLACEHOLDER = Pattern.compile("^\\$\\{[^:}]+(:([^}]*))?\\}$");
    private static final Pattern MGMT_EXPOSURE = Pattern.compile("^management\\.endpoints\\.web\\.exposure\\.include\\s*=(.*)$");
    private static final Pattern MGMT_DETAILS = Pattern.compile("^management\\.endpoint\\.health\\.(group\\.[^.=\\s]+\\.)?show-(details|components)\\s*=\\s*(\\S*)\\s*$");
    private static final Pattern MGMT_PORT = Pattern.compile("^management\\.server\\.port\\s*=\\s*\\S+");
    private static final java.util.Set<String> MGMT_ALLOWED = java.util.Set.of("health", "prometheus");
    private static final String SLO_DOC = "docs/SLO.md §6.1";
    private static final String CVE_DOC = "docs/harness.md §7.16・https://spring.io/security/cve-2026-47841";
    static final String CVE_2026_47841 = "deps/cve-2026-47841";
    // UV を必須にする書き方（定数・static import）。既定の PREFERRED は当たらない
    private static final Pattern UV_REQUIRED = Pattern.compile(
            "UserVerificationRequirement\\s*\\.\\s*REQUIRED\\b"
                    + "|import\\s+static\\s+[\\w.]*UserVerificationRequirement\\s*\\.\\s*(REQUIRED|\\*)");
    private static final Pattern SPRING_SESSION = Pattern.compile("<artifactId>\\s*spring-session[\\w-]*\\s*</artifactId>");
    private static final Pattern VERSION = Pattern.compile("^(\\d+)\\.(\\d+)\\.(\\d+)(?:\\.(\\d+))?");

    /** src/main/java の1ファイル。{@code layer} は com.example.authserver の直下のパッケージ名（ルート直下なら ""）。 */
    static void checkJava(Path file, List<String> lines, String layer, Violations v) {
        boolean buildsClient = false;
        int frameHitUntil = -1;
        int firstClientLine = 0;
        String firstClientRaw = null;
        boolean pkce = false;
        boolean rotation = false;
        for (int i = 0; i < lines.size(); i++) {
            String raw = lines.get(i);
            String code = stripLineComment(raw);
            String t = code.trim();
            if (t.startsWith("*") || t.startsWith("/*")) {
                continue;
            }
            int n = i + 1;
            if (NOOP.matcher(code).find()) {
                v.add(file, n, raw, "secret/noop-encoder", "`{noop}`＝平文のまま保存・照合している",
                        "PasswordEncoder（DelegatingPasswordEncoder）で encode した値を保存する", DOC);
            }
            if (SECRET_CALL.matcher(code).find() || SECRET_ASSIGN.matcher(code).find()) {
                v.add(file, n, raw, "secret/hardcoded", "パスワード・シークレットを src/main に直書きしている",
                        "環境変数（${...}）から読む。public リポジトリなので書いた時点で漏えい", DOC);
            }
            if (STDOUT.matcher(code).find()) {
                v.add(file, n, raw, "log/stdout", "System.out／System.err を使っている",
                        "SLF4J のロガー（LoggerFactory.getLogger）を使う", DOC);
            }
            if (LOG_CALL.matcher(code).find()) {
                String args = stripStrings(joinUntil(lines, i, ";", 5));
                Matcher m = SENSITIVE_IDENT.matcher(args.substring(firstLogParen(args)));
                if (m.find()) {
                    v.add(file, n, raw, "log/sensitive", "ログにトークン・パスワード・リンク等を渡している（" + m.group() + "）",
                            "値そのものは出さない（件数・有無・ハッシュの先頭など判別に要る最小限にする）。OWASP ASVS V7", DOC);
                }
            }
            if (CLIENT_BUILD.matcher(code).find() && !buildsClient) {
                buildsClient = true;
                firstClientLine = n;
                firstClientRaw = raw;
            }
            if (code.contains("requireProofKey(true)")) {
                pkce = true;
            }
            if (code.contains("reuseRefreshTokens(false)")) {
                rotation = true;
            }
            Matcher r = REDIRECT.matcher(code);
            while (r.find()) {
                String uri = r.group(2);
                if (!allowedRedirect(uri)) {
                    v.add(file, n, raw, "oauth/redirect-uri-https", r.group(1) + " が https でも loopback でもない（" + uri + "）",
                            "https:// か http://127.0.0.1 / http://[::1] だけにする。localhost とワイルドカードは不可（RFC 8252 §7.3・RFC 9700 §4.1）", DOC);
                }
            }
            if (GRANT.matcher(code).find()) {
                v.add(file, n, raw, "oauth/implicit-password-grant", "implicit／password の grant を使っている",
                        "認可コード＋PKCE を使う（RFC 9700 §2.1.2・§2.4）", DOC);
            }
            if (code.contains("csrf") && CSRF_OFF.matcher(joinUntil(lines, i, null, 4)).find()
                    || CSRF_OFF.matcher(code).find()) {
                v.add(file, n, raw, "web/csrf-disable", "CSRF を無効化／一部の経路を除外している",
                        "フォームは th:action で送れば CSRF トークンが自動で入る。どうしても除外するなら理由を rules:allow に書く", DOC);
            }
            if (i > frameHitUntil && (code.contains("frameOptions") || code.contains("headers") || code.contains("defaultsDisabled"))) {
                Matcher fm = FRAME_OFF.matcher(joinUntil(lines, i, null, 4));
                if (fm.find()) {
                    // 報告と抑止は、当たった文字列の終わりがある行（1つの違反を1件・本当の行に）。次はその行の後から探す
                    int k = lineAt(lines, i, fm.end() - 1);
                    frameHitUntil = k;
                    v.add(file, k + 1, lines.get(k), "web/frame-options-disable", "X-Frame-Options（枠に入れさせない守り）を外している",
                            "外さない（Spring Security の既定は DENY）。同じサイトの枠だけ許すなら frameOptions(f -> f.sameOrigin())。ログイン・同意の画面を他のサイトの枠に入れさせない（RFC 6749 §10.13）", DOC);
                }
            }
            Matcher im = IMPORT.matcher(t);
            if (im.find()) {
                String to = im.group(1);
                if (("data".equals(layer) && ("web".equals(to) || "service".equals(to)))
                        || ("service".equals(layer) && "web".equals(to))) {
                    v.add(file, n, raw, "arch/layer", layer + " が " + to + " に依存している",
                            "web → service → data の向きにする（下の層は上の層を知らない）", DOC);
                }
            }
        }
        if (buildsClient && !pkce) {
            v.add(file, firstClientLine, firstClientRaw, "oauth/pkce-required", "RegisteredClient で PKCE を必須にしていない",
                    "ClientSettings.builder().requireProofKey(true)（機密クライアントも。RFC 9700 §2.1.1・OAuth 2.1）", DOC);
        }
        if (buildsClient && !rotation) {
            v.add(file, firstClientLine, firstClientRaw, "oauth/refresh-rotation", "リフレッシュトークンを使い回す設定（既定）のまま",
                    "TokenSettings.builder().reuseRefreshTokens(false)（漏えいの検知・RFC 9700 §4.14）", DOC);
        }
    }

    /** src/main/resources の .properties。{@code defaultProfile} は既定と同じ規則を当てるとき true（{@link #strictProfile}）。 */
    static void checkProperties(Path file, List<String> lines, boolean defaultProfile, Violations v) {
        for (int i = 0; i < lines.size(); i++) {
            String raw = lines.get(i);
            String t = raw.trim();
            if (t.isEmpty() || t.startsWith("#")) {
                continue;
            }
            int n = i + 1;
            Matcher s = PROP_SECRET.matcher(t);
            if (s.find()) {
                String value = s.group(3).trim();
                Matcher ph = PLACEHOLDER.matcher(value);
                boolean fromEnv = ph.find() && (ph.group(2) == null || ph.group(2).isEmpty()); // ${X} か ${X:}（既定値に秘密を書かない）
                if (!value.isEmpty() && !fromEnv) {
                    v.add(file, n, raw, "secret/hardcoded", "パスワード・シークレットを設定ファイルに直書きしている",
                            "${環境変数} で受け取る（.env.example に名前だけ書く）", DOC);
                }
            }
            if (!defaultProfile) {
                continue;
            }
            Matcher ex = MGMT_EXPOSURE.matcher(t);
            if (ex.find()) {
                for (String item : ex.group(1).split(",")) {
                    if (!MGMT_ALLOWED.contains(item.trim())) {
                        v.add(file, n, raw, "config/management-exposure", "health・prometheus 以外の actuator を公開している（" + item.trim() + "）",
                                "exposure.include は health,prometheus だけにする（env・beans・heapdump 等は資格情報や内部情報が出る）", SLO_DOC);
                        break;
                    }
                }
            }
            Matcher det = MGMT_DETAILS.matcher(t);
            if (det.find() && !"never".equals(det.group(3))) {
                v.add(file, n, raw, "config/management-exposure", "health の詳細（DB 等の部品の状態）を出している",
                        "show-details・show-components は never にする", SLO_DOC);
            }
            if (DDL.matcher(t).find() || SHOW_SQL.matcher(t).find() || LOG_LEVEL.matcher(t).find()) {
                v.add(file, n, raw, "config/prod-defaults", "既定のプロファイルに開発向けの設定がある",
                        "ddl-auto は validate／none、show-sql と DEBUG は application-dev.properties へ", DOC);
            }
        }
    }

    /** 既定の application.properties：actuator を利用者向けのポートに出さないよう、管理用ポートを必ず分けて書く（docs/SLO.md §6.1）。 */
    static void checkManagementPort(Path file, List<String> lines, Violations v) {
        for (String raw : lines) {
            if (MGMT_PORT.matcher(raw.trim()).find()) {
                return;
            }
        }
        v.add(file, 0, null, "config/management-port", "management.server.port が無い＝actuator が利用者向けのポートに出る",
                "management.server.port=${MANAGEMENT_PORT:8081} を書き、そのポートは外に出さない", SLO_DOC);
    }

    /**
     * CVE-2026-47841（WebAuthn の UV の素通り）の対象の Spring Security か。対象は 6.4.0〜6.4.18・6.5.0〜6.5.11・7.0.0〜7.0.6・7.1.0
     * （7.0.6.1・7.1.0.1 は直った版）。読めない版は対象とみなす（見張りを黙って外さない）。
     */
    static boolean affectedByCve202647841(String version) {
        Matcher m = VERSION.matcher(version == null ? "" : version);
        if (!m.find()) {
            return true;
        }
        int major = Integer.parseInt(m.group(1));
        int minor = Integer.parseInt(m.group(2));
        int patch = Integer.parseInt(m.group(3));
        boolean hotfix = m.group(4) != null;
        if (major == 6 && minor == 4) {
            return patch <= 18;
        }
        if (major == 6 && minor == 5) {
            return patch <= 11;
        }
        if (major == 7 && minor == 0) {
            return patch < 6 || (patch == 6 && !hotfix);
        }
        if (major == 7 && minor == 1) {
            return patch == 0 && !hotfix;
        }
        return false;
    }

    /** CVE-2026-47841 の前提の1つ目：src/main/java で UV を必須にしている（対象の版のときだけ当てる）。 */
    static void checkUserVerificationRequired(Path file, List<String> lines, String securityVersion, Violations v) {
        if (!affectedByCve202647841(securityVersion)) {
            return;
        }
        for (int i = 0; i < lines.size(); i++) {
            String raw = lines.get(i);
            String code = stripLineComment(raw);
            String t = code.trim();
            if (t.startsWith("*") || t.startsWith("/*")) {
                continue;
            }
            if (UV_REQUIRED.matcher(code).find()) {
                v.add(file, i + 1, raw, CVE_2026_47841, "Spring Security " + securityVersion + "（CVE-2026-47841 の対象）で UV を必須にしている",
                        "先に Spring Security を 7.0.7 / 7.1.1 以上（Spring Boot 4）に上げる。分散セッションと組むと UV を素通りされる", CVE_DOC);
            }
        }
    }

    /** CVE-2026-47841 の前提のもう1つ：Spring Session（分散セッション）を入れている（対象の版のときだけ当てる）。当たったら true。 */
    static boolean checkSpringSession(Path file, List<String> lines, String securityVersion, Violations v) {
        if (!affectedByCve202647841(securityVersion)) {
            return false;
        }
        boolean hit = false;
        for (int i = 0; i < lines.size(); i++) {
            String raw = lines.get(i);
            if (SPRING_SESSION.matcher(raw).find()) {
                v.add(file, i + 1, raw, CVE_2026_47841, "Spring Security " + securityVersion + "（CVE-2026-47841 の対象）で Spring Session を入れている",
                        "先に Spring Security を 7.0.7 / 7.1.1 以上（Spring Boot 4）に上げる。UV を必須にすると素通りされる", CVE_DOC);
                hit = true;
            }
        }
        return hit;
    }

    /**
     * CVE-2026-47841 の前提：pom.xml に書いていない（推移的な依存で入った）Spring Session がクラスパスにある。
     * pom.xml で当たっていたら二重に数えない。
     */
    static void checkSpringSessionOnClasspath(Path pom, boolean declaredInPom, boolean onClasspath, String securityVersion, Violations v) {
        if (declaredInPom || !onClasspath || !affectedByCve202647841(securityVersion)) {
            return;
        }
        v.add(pom, 0, null, CVE_2026_47841, "Spring Security " + securityVersion + "（CVE-2026-47841 の対象）で Spring Session がクラスパスにある（推移的な依存）",
                "先に Spring Security を 7.0.7 / 7.1.1 以上（Spring Boot 4）に上げるか、Spring Session を持ち込む依存を外す", CVE_DOC);
    }

    /** https か、http の loopback（host が 127.0.0.1 か [::1] に完全一致・userinfo 無し）だけ。前方一致では判定しない。 */
    static boolean allowedRedirect(String uri) {
        if (uri.contains("*")) {
            return false;
        }
        try {
            URI u = new URI(uri);
            if (u.getRawUserInfo() != null || u.getHost() == null) {
                return false;
            }
            if ("https".equals(u.getScheme())) {
                return true;
            }
            return "http".equals(u.getScheme()) && ("127.0.0.1".equals(u.getHost()) || "[::1]".equals(u.getHost()));
        } catch (URISyntaxException e) {
            return false;
        }
    }

    /** i 行目から、{@code end} を含む行まで（end が null なら max 行まで）をコメントを落としてつなぐ。 */
    /** {@link #joinUntil}（end なし）でつないだ文字列の {@code offset} 文字目が、どの行から来たか。 */
    static int lineAt(List<String> lines, int i, int offset) {
        int pos = 0;
        for (int k = i; k < lines.size(); k++) {
            pos += stripLineComment(lines.get(k)).length() + 1;
            if (offset < pos) {
                return k;
            }
        }
        return lines.size() - 1;
    }

    static String joinUntil(List<String> lines, int i, String end, int max) {
        StringBuilder sb = new StringBuilder();
        for (int k = i; k < lines.size() && k < i + max; k++) {
            String c = stripLineComment(lines.get(k));
            sb.append(c).append(' ');
            if (end != null && c.contains(end)) {
                break;
            }
        }
        return sb.toString();
    }

    /** src/main/resources のファイル名だけで決まるもの：YAML はセンサーが読まない＝黙ってすり抜けるので使わせない。 */
    static void checkResourceName(Path file, Violations v) {
        String name = file.getFileName().toString();
        if (name.endsWith(".yml") || name.endsWith(".yaml")) {
            v.add(file, 0, null, "config/yaml-unscanned", "YAML の設定ファイルは規約テストが読まない（すり抜ける）",
                    ".properties で書く。YAML を使うなら先に AuthRules に YAML の判定を足す", DOC);
        }
    }

    /** 既定と同じ規則を当てるか：application.properties と、dev 以外のプロファイル（application-prod 等）。 */
    static boolean strictProfile(String fileName) {
        return fileName.startsWith("application") && fileName.endsWith(".properties")
                && !"application-dev.properties".equals(fileName);
    }

    /** 行末の // コメントを落とす（文字列の中の // は残す）。 */
    static String stripLineComment(String line) {
        boolean inString = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\\' && inString) {
                i++;
            } else if (c == '"') {
                inString = !inString;
            } else if (!inString && c == '/' && i + 1 < line.length() && line.charAt(i + 1) == '/') {
                return line.substring(0, i);
            }
        }
        return line;
    }

    /** 文字列リテラルの中身を空にする（ログの文言に「token」と書いただけでは当てない）。 */
    static String stripStrings(String line) {
        return line.replaceAll("\"(\\\\.|[^\"\\\\])*\"", "\"\"");
    }

    private static int firstLogParen(String code) {
        Matcher m = LOG_CALL.matcher(code);
        return m.find() ? m.end() : 0;
    }
}
