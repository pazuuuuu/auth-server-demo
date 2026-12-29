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
    void メッセージにURLやパスワードを出さない() {
        String url = HOST + "?user=postgres.abcdefghij&password=s3cret-pass&sslmode=require";
        assertThat(DatabaseTls.problem(url)).contains("'require'").doesNotContain("s3cret-pass")
                .doesNotContain("pooler.example.com").doesNotContain("abcdefghij");
        assertThat(DatabaseTls.problem(HOST + "?sslmode=s3cret-pass-that-is-long-enough")).doesNotContain("s3cret-pass-that-is-long");
    }

    @Test
    void DataSourceを作った時点でDBにつなぐ前に止める() {
        BeanPostProcessor check = DatabaseTls.databaseTlsCheck(
                new MockEnvironment().withProperty("spring.datasource.url", HOST + "?sslmode=require"));
        DataSource dataSource = new HikariDataSource();
        assertThatThrownBy(() -> check.postProcessBeforeInitialization(dataSource, "dataSource"))
                .isInstanceOf(IllegalStateException.class).hasMessageStartingWith("DB_URL: sslmode must be verify-full");
        // DataSource でない Bean は見ない
        assertThat(check.postProcessBeforeInitialization("x", "other")).isEqualTo("x");
    }
}
