package com.example.authserver.rules;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * カナリア：各ルールに「必ず当たるべき見本」と「当たってはいけない見本」を当てる。
 * ルールを書き換えて事実上無効にしても、ここが落ちて気づける。名前を *RulesTest にして Stop フックでも流す。
 * 見本の違反は記録しない（{@code new Violations(..., false)}）。
 */
class CanaryRulesTest {

    private static final Path JAVA_FILE = Paths.get("src/main/java/com/example/authserver/config/Canary.java");

    static Stream<Arguments> 当たるべきJava() {
        return Stream.of(
                Arguments.of("secret/noop-encoder", "", ".clientSecret(\"{noop}secret\")"),
                Arguments.of("secret/hardcoded", "", ".clientSecret(\"plain\")"),
                Arguments.of("secret/hardcoded", "", "new User(\"u\", passwordEncoder.encode(\"password\"), true);"),
                Arguments.of("secret/hardcoded", "", "String password = \"hunter2\";"),
                Arguments.of("log/stdout", "", "System.out.println(\"x\");"),
                Arguments.of("log/stdout", "", "System.err.println(e);"),
                Arguments.of("log/sensitive", "", "log.info(\"reset {}\", resetLink);"),
                Arguments.of("log/sensitive", "", "logger.debug(\"t=\" + token);"),
                Arguments.of("oauth/pkce-required", "", "RegisteredClient.withId(id).clientId(\"c\")"),
                Arguments.of("oauth/refresh-rotation", "", "RegisteredClient.withId(id).clientId(\"c\")"),
                Arguments.of("oauth/redirect-uri-https", "", ".redirectUri(\"http://localhost:8080/cb\")"),
                Arguments.of("oauth/redirect-uri-https", "", ".redirectUri(\"https://*.example.com/cb\")"),
                Arguments.of("oauth/implicit-password-grant", "", ".authorizationGrantType(AuthorizationGrantType.IMPLICIT)"),
                Arguments.of("oauth/implicit-password-grant", "", ".authorizationGrantType(new AuthorizationGrantType(\"password\"))"),
                Arguments.of("web/csrf-disable", "", "http.csrf(AbstractHttpConfigurer::disable);"),
                Arguments.of("web/csrf-disable", "", "http.csrf(c -> c.disable());"),
                Arguments.of("web/csrf-disable", "", ".csrf(csrf -> csrf.ignoringRequestMatchers(\"/x/**\"))"),
                Arguments.of("web/csrf-disable", "", "http.csrf((csrf) -> csrf.disable());"),
                Arguments.of("web/csrf-disable", "", "http.csrf(CsrfConfigurer::disable);"),
                Arguments.of("oauth/redirect-uri-https", "", ".redirectUri(\"http://127.0.0.1.attacker.example/cb\")"),
                Arguments.of("oauth/redirect-uri-https", "", ".redirectUri(\"http://127.0.0.1@evil.example/cb\")"),
                Arguments.of("web/frame-options-disable", "", ".headers(h -> h.frameOptions(f -> f.disable()))"),
                Arguments.of("web/frame-options-disable", "", ".headers((headers) -> headers.frameOptions(HeadersConfigurer.FrameOptionsConfig::disable))"),
                Arguments.of("web/frame-options-disable", "", "http.headers(AbstractHttpConfigurer::disable);"),
                Arguments.of("web/frame-options-disable", "", "http.headers(h -> h.disable());"),
                Arguments.of("web/frame-options-disable", "", "http.headers().frameOptions().disable();"),
                Arguments.of("web/frame-options-disable", "", "http.headers().disable();"),
                Arguments.of("web/frame-options-disable", "", ".headers(h -> h.defaultsDisabled())"),
                Arguments.of("web/frame-options-disable", "", ".headers(h -> h.frameOptions(f -> { f.disable(); }))"),
                Arguments.of("web/frame-options-disable", "", ".frameOptions((HeadersConfigurer<HttpSecurity>.FrameOptionsConfig f) -> f.disable())"),
                Arguments.of("arch/layer", "data", "import com.example.authserver.web.LoginController;"),
                Arguments.of("arch/layer", "service", "import com.example.authserver.web.LoginController;"),
                Arguments.of("rules/allow-needs-reason", "", "System.out.println(\"x\"); // rules:allow log/stdout"));
    }

    @ParameterizedTest(name = "{0} は {2} に当たる")
    @MethodSource("当たるべきJava")
    void Javaの違反見本に当たる(String rule, String layer, String line) {
        assertThat(java(layer, line)).contains(rule);
    }

    static Stream<Arguments> 当たってはいけないJava() {
        return Stream.of(
                Arguments.of("", ".clientSecret(passwordEncoder.encode(clientSecret))"),
                Arguments.of("", "public static final String ACR_PASSWORD = \"urn:oasis:names:tc:SAML:2.0:ac:classes:Password\";"),
                Arguments.of("", "log.info(\"password reset requested\");"),
                Arguments.of("", "log.debug(\"refresh TTL {}\", timeToLive);"),
                Arguments.of("", ".redirectUri(\"http://127.0.0.1:8080/login/oauth2/code/c\")"),
                Arguments.of("", ".redirectUri(\"https://oidcdebugger.com/debug\")"),
                Arguments.of("", "// System.out.println(\"commented out\");"),
                Arguments.of("", " * System.out in javadoc {noop}"),
                Arguments.of("", "System.out.println(\"x\"); // rules:allow log/stdout カナリアの見本"),
                Arguments.of("", "http.csrf(Customizer.withDefaults());"),
                Arguments.of("", ".headers(h -> h.frameOptions(f -> f.sameOrigin()))"),
                Arguments.of("", ".headers(h -> h.cacheControl(c -> c.disable()))"),
                Arguments.of("", ".headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives(\"frame-ancestors 'none'\")))"),
                Arguments.of("", ".authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)"),
                Arguments.of("", ".redirectUri(\"http://[::1]:8080/cb\")"),
                Arguments.of("web", "import com.example.authserver.service.PasswordResetTokenService;"),
                Arguments.of("service", "import com.example.authserver.data.UserRepository;"));
    }

    @ParameterizedTest(name = "{1} には当たらない")
    @MethodSource("当たってはいけないJava")
    void Javaの正しい見本には当たらない(String layer, String line) {
        assertThat(java(layer, line)).isEmpty();
    }

    @ParameterizedTest(name = "PKCE とローテーションを設定すれば当たらない")
    @MethodSource("設定済みのクライアント")
    void 設定済みのクライアントには当たらない(List<String> lines) {
        Violations v = new Violations("canary", false);
        AuthRules.checkJava(JAVA_FILE, lines, "config", v);
        assertThat(v.ruleIds()).doesNotContain("oauth/pkce-required", "oauth/refresh-rotation");
    }

    static Stream<Arguments> 設定済みのクライアント() {
        return Stream.of(Arguments.of(Arrays.asList(
                "RegisteredClient.withId(id)",
                "  .clientSettings(ClientSettings.builder().requireProofKey(true).build())",
                "  .tokenSettings(TokenSettings.builder().reuseRefreshTokens(false).build())")));
    }

    static Stream<Arguments> 設定の見本() {
        return Stream.of(
                Arguments.of(true, "spring.jpa.hibernate.ddl-auto=update", "config/prod-defaults"),
                Arguments.of(true, "spring.jpa.show-sql=true", "config/prod-defaults"),
                Arguments.of(true, "logging.level.org.springframework.security=DEBUG", "config/prod-defaults"),
                Arguments.of(true, "spring.datasource.password=hunter2", "secret/hardcoded"),
                Arguments.of(false, "app.oidc-client.secret=plain", "secret/hardcoded"),
                Arguments.of(false, "app.oidc-client.secret=${OIDC_CLIENT_SECRET:hunter2}", "secret/hardcoded"),
                Arguments.of(false, "app.demo-user.password=${DEMO_USER_PASSWORD:}", null),
                Arguments.of(true, "spring.jpa.hibernate.ddl-auto=validate", null),
                Arguments.of(true, "spring.datasource.password=${DB_PASSWORD}", null),
                Arguments.of(false, "logging.level.org.springframework.security=DEBUG", null),
                Arguments.of(true, "management.endpoints.web.exposure.include=*", "config/management-exposure"),
                Arguments.of(true, "management.endpoints.web.exposure.include=health,prometheus,env", "config/management-exposure"),
                Arguments.of(true, "management.endpoint.health.show-details=always", "config/management-exposure"),
                Arguments.of(true, "management.endpoint.health.show-components=when-authorized", "config/management-exposure"),
                Arguments.of(true, "management.endpoints.web.exposure.include=health, prometheus", null),
                Arguments.of(true, "management.endpoint.health.show-details=never", null),
                Arguments.of(true, "management.endpoint.health.group.readiness.show-details=always", "config/management-exposure"),
                Arguments.of(true, "management.endpoint.health.group.liveness.show-components=never", null));
    }

    @ParameterizedTest(name = "{1} → {2}")
    @MethodSource("設定の見本")
    void 設定の見本(boolean defaultProfile, String line, String rule) {
        Violations v = new Violations("canary", false);
        AuthRules.checkProperties(Paths.get("src/main/resources/application.properties"), Arrays.asList(line), defaultProfile, v);
        if (rule == null) {
            assertThat(v.ruleIds()).isEmpty();
        } else {
            assertThat(v.ruleIds()).contains(rule);
        }
    }

    @ParameterizedTest
    @MethodSource("CVEの対象の版")
    void CVE_2026_47841の対象の版(String version, boolean affected) {
        assertThat(AuthRules.affectedByCve202647841(version)).isEqualTo(affected);
    }

    static Stream<Arguments> CVEの対象の版() {
        return Stream.of(
                Arguments.of("6.4.1", true), Arguments.of("6.4.18", true), Arguments.of("6.4.19", false),
                Arguments.of("6.5.11", true), Arguments.of("6.5.12", false),
                Arguments.of("7.0.6", true), Arguments.of("7.0.6.1", false), Arguments.of("7.0.7", false),
                Arguments.of("7.1.0", true), Arguments.of("7.1.0.1", false), Arguments.of("7.1.1", false),
                Arguments.of("7.2.0", false), Arguments.of("", true), Arguments.of("unknown", true));
    }

    @ParameterizedTest
    @MethodSource("UVを必須にする書き方")
    void 対象の版でUVを必須にすると当たる(String line) {
        Violations v = new Violations("canary", false);
        AuthRules.checkUserVerificationRequired(JAVA_FILE, Arrays.asList(line), "6.5.11", v);
        assertThat(v.ruleIds()).containsExactly("deps/cve-2026-47841");
    }

    static Stream<String> UVを必須にする書き方() {
        return Stream.of(
                ".userVerification(UserVerificationRequirement.REQUIRED)",
                "UserVerificationRequirement uv = UserVerificationRequirement .REQUIRED;",
                "import static org.springframework.security.web.webauthn.api.UserVerificationRequirement.REQUIRED;",
                "import static org.springframework.security.web.webauthn.api.UserVerificationRequirement.*;");
    }

    @Test
    void UVを必須にしない書き方と直った版とコメントには当たらない() {
        Violations v = new Violations("canary", false);
        AuthRules.checkUserVerificationRequired(JAVA_FILE, Arrays.asList(
                ".userVerification(UserVerificationRequirement.PREFERRED)",
                "// UserVerificationRequirement.REQUIRED にはしない",
                " * UserVerificationRequirement.REQUIRED は CVE の前提"), "6.5.11", v);
        AuthRules.checkUserVerificationRequired(JAVA_FILE, Arrays.asList(".userVerification(UserVerificationRequirement.REQUIRED)"), "7.0.7", v);
        assertThat(v.ruleIds()).isEmpty();
    }

    @Test
    void 対象の版でSpringSessionを入れると当たり直った版や別の依存には当たらない() {
        Path pom = Paths.get("pom.xml");
        Violations hit = new Violations("canary", false);
        assertThat(AuthRules.checkSpringSession(pom, Arrays.asList("<artifactId>spring-session-data-redis</artifactId>"), "6.5.11", hit)).isTrue();
        assertThat(AuthRules.checkSpringSession(pom, Arrays.asList("<artifactId> spring-session-jdbc </artifactId>"), "6.4.1", hit)).isTrue();
        assertThat(hit.ruleIds()).containsExactly("deps/cve-2026-47841", "deps/cve-2026-47841");

        Violations none = new Violations("canary", false);
        assertThat(AuthRules.checkSpringSession(pom, Arrays.asList("<artifactId>spring-session-data-redis</artifactId>"), "7.1.1", none)).isFalse();
        assertThat(AuthRules.checkSpringSession(pom, Arrays.asList("<artifactId>spring-boot-starter-security</artifactId>"), "6.5.11", none)).isFalse();
        assertThat(none.ruleIds()).isEmpty();
    }

    @Test
    void 推移的な依存でSpringSessionがクラスパスにあると対象の版でだけ当たり二重に数えない() {
        Path pom = Paths.get("pom.xml");
        Violations hit = new Violations("canary", false);
        AuthRules.checkSpringSessionOnClasspath(pom, false, true, "6.5.11", hit);
        assertThat(hit.ruleIds()).containsExactly("deps/cve-2026-47841");

        Violations none = new Violations("canary", false);
        AuthRules.checkSpringSessionOnClasspath(pom, false, true, "7.0.7", none);   // 直った版
        AuthRules.checkSpringSessionOnClasspath(pom, true, true, "6.5.11", none);   // pom で当たった後
        AuthRules.checkSpringSessionOnClasspath(pom, false, false, "6.5.11", none);  // クラスパスに無い
        assertThat(none.ruleIds()).isEmpty();
    }

    @Test
    void 既定の設定に管理用ポートが無ければ当たる() {
        Violations v = new Violations("canary", false);
        AuthRules.checkManagementPort(Paths.get("src/main/resources/application.properties"),
                Arrays.asList("management.endpoints.web.exposure.include=health,prometheus", "# management.server.port=8081"), v);
        assertThat(v.ruleIds()).contains("config/management-port");
    }

    @Test
    void 既定の設定に管理用ポートがあれば当たらない() {
        Violations v = new Violations("canary", false);
        AuthRules.checkManagementPort(Paths.get("src/main/resources/application.properties"),
                Arrays.asList("management.server.port=${MANAGEMENT_PORT:8081}"), v);
        assertThat(v.ruleIds()).isEmpty();
    }

    @Test
    void 抑止は当たった行だけに効き下の本物の違反は隠さない() {
        Violations v = new Violations("canary", false);
        AuthRules.checkJava(JAVA_FILE, Arrays.asList(
                ".headers(h -> h.defaultsDisabled() // rules:allow web/frame-options-disable 見出しを1つずつ足し直す",
                "    .contentTypeOptions(Customizer.withDefaults())",
                "    .frameOptions(f -> f.disable()))"), "", v);
        assertThat(v.ruleIds()).containsExactly("web/frame-options-disable");
    }

    @Test
    void 違反は当たった文字列の終わりの行で報告する() {
        Violations v = new Violations("canary", false);
        AuthRules.checkJava(JAVA_FILE, Arrays.asList(
                ".headers(h -> h.frameOptions(f -> f.sameOrigin()) // rules:allow web/frame-options-disable 正しい行には要らない抑止",
                "    .contentTypeOptions(c -> c.disable()))",
                ".frameOptions(f -> f.disable())"), "", v);
        assertThat(v.ruleIds()).containsExactly("web/frame-options-disable");
    }

    @Test
    void 複数行の1つの違反は1件に数える() {
        Violations v = new Violations("canary", false);
        AuthRules.checkJava(JAVA_FILE, Arrays.asList(".headers(headers -> headers", "    .frameOptions(frame -> frame", "        .disable()))"), "", v);
        assertThat(v.ruleIds()).containsExactly("web/frame-options-disable");
    }

    static Stream<Arguments> 複数行にまたがる違反() {
        return Stream.of(
                Arguments.of("web/csrf-disable", Arrays.asList("http.csrf(c -> c", "    .disable());")),
                Arguments.of("web/frame-options-disable", Arrays.asList(".headers(headers -> headers", "    .frameOptions(frame -> frame", "        .disable()))")),
                Arguments.of("log/sensitive", Arrays.asList("log.info(\"reset link {}\",", "    resetLink);")));
    }

    @ParameterizedTest(name = "{0} は複数行でも当たる")
    @MethodSource("複数行にまたがる違反")
    void 複数行にまたがる違反に当たる(String rule, List<String> lines) {
        Violations v = new Violations("canary", false);
        AuthRules.checkJava(JAVA_FILE, lines, "", v);
        assertThat(v.ruleIds()).contains(rule);
    }

    @ParameterizedTest(name = "{0} → {1}")
    @MethodSource("設定ファイルの名前")
    void 設定ファイルの名前(String name, String rule, boolean strict) {
        Violations v = new Violations("canary", false);
        AuthRules.checkResourceName(Paths.get("src/main/resources/" + name), v);
        if (rule == null) {
            assertThat(v.ruleIds()).isEmpty();
        } else {
            assertThat(v.ruleIds()).contains(rule);
        }
        assertThat(AuthRules.strictProfile(name)).isEqualTo(strict);
    }

    static Stream<Arguments> 設定ファイルの名前() {
        return Stream.of(
                Arguments.of("application.yml", "config/yaml-unscanned", false),
                Arguments.of("application-prod.yaml", "config/yaml-unscanned", false),
                Arguments.of("application.properties", null, true),
                Arguments.of("application-prod.properties", null, true),
                Arguments.of("application-dev.properties", null, false));
    }

    private static List<String> java(String layer, String line) {
        Violations v = new Violations("canary", false);
        AuthRules.checkJava(JAVA_FILE, Arrays.asList(line), layer, v);
        return v.ruleIds();
    }
}
