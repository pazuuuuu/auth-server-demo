package com.example.authserver.rules;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.SpringSecurityCoreVersion;

/**
 * 認証・認可の規約（docs/harness.md §3.1）を src/main に当てる。違反は file:line・ルールID・直し方・根拠つきで落ちる。
 * 例外はその行の {@code rules:allow <ルールID> <理由>} だけ（理由なしは違反）。
 */
class AuthRulesTest {

    private static final Path JAVA = Paths.get("src/main/java");
    private static final Path RESOURCES = Paths.get("src/main/resources");
    private static final Path ROOT_PACKAGE = Paths.get("src/main/java/com/example/authserver");

    @Test
    void javaのソースが認証認可の規約を守る() throws IOException {
        Violations v = new Violations("AuthRulesTest");
        for (Path file : files(JAVA, ".java")) {
            AuthRules.checkJava(file, read(file), layerOf(file), v);
        }
        v.assertNone();
    }

    @Test
    void 設定ファイルが認証認可の規約を守る() throws IOException {
        Violations v = new Violations("AuthRulesTest");
        for (Path file : files(RESOURCES, "")) {
            AuthRules.checkResourceName(file, v);
        }
        for (Path file : files(RESOURCES, ".properties")) {
            AuthRules.checkProperties(file, read(file), AuthRules.strictProfile(file.getFileName().toString()), v);
        }
        AuthRules.checkManagementPort(RESOURCES.resolve("application.properties"), read(RESOURCES.resolve("application.properties")), v);
        v.assertNone();
    }

    @Test
    void 既知の脆弱性の前提を作らない() throws IOException {
        // CVE-2026-47841：対象の Spring Security で「UV を必須にする」か「分散セッションを入れる」と当たる（docs/harness.md §7.16）
        Violations v = new Violations("AuthRulesTest");
        String version = SpringSecurityCoreVersion.getVersion();
        for (Path file : files(JAVA, ".java")) {
            AuthRules.checkUserVerificationRequired(file, read(file), version, v);
        }
        Path pom = Paths.get("pom.xml");
        boolean declared = AuthRules.checkSpringSession(pom, read(pom), version, v);
        if (!declared && AuthRules.affectedByCve202647841(version) && onClasspath("org.springframework.session.Session")) {
            v.add(pom, 0, null, AuthRules.CVE_2026_47841, "Spring Security " + version + "（CVE-2026-47841 の対象）で Spring Session がクラスパスにある（推移的な依存）",
                    "先に Spring Security を 7.0.7 / 7.1.1 以上（Spring Boot 4）に上げるか、Spring Session を外す", "docs/harness.md §7.16");
        }
        v.assertNone();
    }

    private static boolean onClasspath(String className) {
        try {
            Class.forName(className, false, AuthRulesTest.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

    static String layerOf(Path file) {
        Path rel = ROOT_PACKAGE.relativize(file);
        return rel.getNameCount() > 1 ? rel.getName(0).toString() : "";
    }

    private static List<Path> files(Path dir, String suffix) throws IOException {
        try (Stream<Path> s = Files.walk(dir)) {
            return s.filter(Files::isRegularFile).filter(p -> p.toString().endsWith(suffix)).sorted().collect(Collectors.toList());
        }
    }

    private static List<String> read(Path file) throws IOException {
        return Files.readAllLines(file, StandardCharsets.UTF_8);
    }
}
