package com.example.authserver.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.mock.env.MockEnvironment;

import com.zaxxer.hikari.HikariDataSource;

/** DB の接続が verify-full でなければ起動しない（docs/deploy.md §4）。 */
class DatabaseTlsTest {

    private static final String HOST = "jdbc:postgresql://aws-0-xx-1.pooler.example.com:5432/postgres";

    @Test
    void 外のDBにはverify_fullでなければつながない() {
        for (String bad : new String[] {
                HOST,
                HOST + "?sslmode=require",
                HOST + "?sslmode=prefer",
                HOST + "?sslmode=disable",
                HOST + "?sslmode=verify-ca",
                HOST + "?ssl=true",
                HOST + "?SSLMODE=verify-full", // ドライバは名前の大小を区別するので、これは効かない
                HOST + "?sslmode=verify-full&sslmode=require", // 後ろが効く
                HOST + "?sslmode=verify-full&sslfactory=org.postgresql.ssl.NonValidatingFactory",
                HOST + "?sslmode=verify-full&sslfactory=com.example.TrustEverythingFactory", // 決めたもの以外は止める
                HOST + "?sslmode=verify-full&sslhostnameverifier=com.example.AnyHost",
                "jdbc:postgresql://localhost:5432,db.example.com:5432/postgres?sslmode=require", // 1つでも外なら確かめる
        }) {
            assertThat(DatabaseTls.problem(bad)).as(bad).startsWith("DB_URL: ");
        }
    }

    @Test
    void verify_fullか手元のDBかPostgreSQL以外なら通す() {
        for (String ok : new String[] {
                HOST + "?sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
                HOST + "?sslmode=verify-full",
                HOST + "?sslmode=require&sslmode=verify-full",
                "jdbc:postgresql://localhost:5432/authserver",
                "jdbc:postgresql://127.0.0.1/authserver?sslmode=disable",
                "jdbc:postgresql://[::1]:5432/authserver",
                "jdbc:h2:mem:authserver;MODE=PostgreSQL",
        }) {
            assertThat(DatabaseTls.problem(ok)).as(ok).isNull();
        }
        assertThat(DatabaseTls.problem(null)).isNull();
    }

    @Test
    void ドライバに渡るpropertiesからの抜け道も止める() {
        java.util.Properties factory = new java.util.Properties();
        factory.setProperty("sslfactory", "org.postgresql.ssl.NonValidatingFactory");
        assertThat(DatabaseTls.problem(HOST + "?sslmode=verify-full", factory)).startsWith("DB_URL: sslfactory");
        java.util.Properties verifier = new java.util.Properties();
        verifier.setProperty("sslhostnameverifier", "com.example.AnyHost");
        assertThat(DatabaseTls.problem(HOST + "?sslmode=verify-full", verifier)).startsWith("DB_URL: sslhostnameverifier");
        // URL にホストが無く、properties でホストを外に向ける
        java.util.Properties host = new java.util.Properties();
        host.setProperty("PGHOST", "db.example.com");
        assertThat(DatabaseTls.problem("jdbc:postgresql:postgres?sslmode=disable", host)).as("PGHOST").startsWith("DB_URL: sslmode");
        // properties の sslmode は URL の sslmode に負ける（URL が勝つ）
        java.util.Properties mode = new java.util.Properties();
        mode.setProperty("sslmode", "verify-full");
        assertThat(DatabaseTls.problem(HOST + "?sslmode=require", mode)).startsWith("DB_URL: sslmode");
    }

    @Test
    void Hikariでないデータソースは確かめられないのでPostgreSQLなら止める() {
        DataSource other = new org.springframework.jdbc.datasource.SimpleDriverDataSource();
        assertThat(DatabaseTls.problem(other, HOST + "?sslmode=verify-full")).startsWith("DB_URL: the TLS settings");
        assertThat(DatabaseTls.problem(other, "jdbc:h2:mem:x")).isNull();
    }

    @Test
    void sslmodeの書き違いは何が違いそうかを添える_URLは出さない() {
        String vf = "sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory";
        String[][] cases = {
                {HOST + "??" + vf, "'?' appears twice"}, // 2026-12-29 に Render で起きた形
                {HOST + "&" + vf, "no '?' before the settings"},
                {HOST + "？" + vf, "non-ASCII"},
                {HOST + "? " + vf, "spaces"},
                {HOST + "?SSLMODE=verify-full", "lowercase sslmode"},
                {HOST + "??" + vf + "&user=postgres.abcdefghij&password=s3cret-pass", "'?' appears twice"},
        };
        for (String[] c : cases) {
            assertThat(DatabaseTls.problem(c[0])).as(c[0]).startsWith("DB_URL: sslmode must be verify-full (it is not set)")
                    .contains("the URL mentions sslmode but the driver does not read it (possible causes: ").contains(c[1])
                    .doesNotContain("pooler.example.com").doesNotContain("s3cret-pass").doesNotContain("abcdefghij")
;
            // ヒントの部分（決まった文面の「Use …」より前）に、URL の断片（= や & を含む並び）が無い
            String message = DatabaseTls.problem(c[0]);
            String hint = message.substring(message.indexOf("possible causes: "), message.indexOf(". Use ?"));
            assertThat(hint).as(c[0]).doesNotContain("=").doesNotContain("&").doesNotContain("postgres");
        }
        // sslmode と書いていなければ、ただ「無い」と言う
        assertThat(DatabaseTls.problem(HOST)).doesNotContain("mentions sslmode");
    }

    @Test
    void メッセージにURLやパスワードを出さない() {
        String url = HOST + "?user=postgres.abcdefghij&password=s3cret-pass&sslmode=require";
        assertThat(DatabaseTls.problem(url)).contains("'require'").doesNotContain("s3cret-pass")
                .doesNotContain("pooler.example.com").doesNotContain("abcdefghij");
        assertThat(DatabaseTls.problem(HOST + "?sslmode=s3cret-pass-that-is-long-enough")).doesNotContain("s3cret-pass-that-is-long");
    }

    @Test
    void DataSourceを作った時点でDBにつなぐ前に止める() {
        BeanPostProcessor check = DatabaseTls.databaseTlsCheck(new MockEnvironment());
        HikariDataSource dataSource = new HikariDataSource();
        dataSource.setJdbcUrl(HOST + "?sslmode=require");
        assertThatThrownBy(() -> check.postProcessBeforeInitialization(dataSource, "dataSource"))
                .isInstanceOf(IllegalStateException.class).hasMessageStartingWith("DB_URL: sslmode must be verify-full");
        // DataSource でない Bean は見ない
        assertThat(check.postProcessBeforeInitialization("x", "other")).isEqualTo("x");
    }

    /**
     * Spring Boot の DataSource の自動設定に組み込まれて、SQL の初期化（DB につなぐ）より前に効くこと（reviewer の指摘 Y2 の案A）。
     * Hikari は作っただけではつながないので、ホストは解決できない名前でよい。初期化より後に効いていれば、つなぐ所で別のエラーになる。
     */
    private final org.springframework.boot.test.context.runner.ApplicationContextRunner runner =
            new org.springframework.boot.test.context.runner.ApplicationContextRunner()
                    .withConfiguration(org.springframework.boot.autoconfigure.AutoConfigurations.of(
                            org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration.class,
                            org.springframework.boot.autoconfigure.sql.init.SqlInitializationAutoConfiguration.class))
                    .withUserConfiguration(DatabaseTls.class)
                    .withPropertyValues("spring.datasource.username=postgres", "spring.datasource.password=unused",
                            "spring.sql.init.mode=always", "spring.sql.init.schema-locations=classpath:schema.sql");

    @Test
    void 起動のときDBにつなぐ前に止まる() {
        runner.withPropertyValues("spring.datasource.url=jdbc:postgresql://db.invalid:5432/postgres?sslmode=require")
                .run((context) -> assertThat(context).hasFailed().getFailure().rootCause()
                        .hasMessageStartingWith("DB_URL: sslmode must be verify-full"));
        // hikari.jdbc-url で上書きした値も見る（環境の spring.datasource.url だけでは抜けられる）
        runner.withPropertyValues("spring.datasource.url=jdbc:postgresql://db.invalid:5432/postgres?sslmode=verify-full",
                "spring.datasource.hikari.jdbc-url=jdbc:postgresql://db.invalid:5432/postgres?sslmode=disable")
                .run((context) -> assertThat(context).hasFailed().getFailure().rootCause()
                        .hasMessageStartingWith("DB_URL: sslmode must be verify-full"));
        // data-source-properties から証明書の確かめを飛ばす
        runner.withPropertyValues("spring.datasource.url=jdbc:postgresql://db.invalid:5432/postgres?sslmode=verify-full",
                "spring.datasource.hikari.data-source-properties.sslfactory=org.postgresql.ssl.NonValidatingFactory")
                .run((context) -> assertThat(context).hasFailed().getFailure().rootCause()
                        .hasMessageStartingWith("DB_URL: sslfactory"));
    }

    @Test
    void 手元のH2なら確かめずに起動する() {
        runner.withPropertyValues("spring.datasource.url=jdbc:h2:mem:tls;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE",
                "spring.datasource.username=sa", "spring.datasource.password=",
                "spring.sql.init.mode=never")
                .run((context) -> assertThat(context).hasNotFailed());
    }
}
