package com.example.authserver.config;

import java.util.Locale;
import java.util.Properties;
import java.util.Set;

import javax.sql.DataSource;

import com.zaxxer.hikari.HikariDataSource;

import org.postgresql.Driver;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

/**
 * DB への接続が、相手の証明書とホスト名まで確かめる TLS（{@code sslmode=verify-full}）かを、起動のときに確かめる（docs/deploy.md §4）。
 *
 * <p>DB への通信はインターネットを通るので、{@code sslmode=require}（暗号にするが相手を確かめない）では、途中に入った相手に
 * DB のパスワードと利用者のデータを渡しうる。PostgreSQL の URL で {@code verify-full} でなければ、DB につなぐ前に起動を止める。
 * 手元の DB（localhost・127.0.0.1・::1）と、PostgreSQL 以外（テストの H2）は確かめない。
 *
 * <p>メッセージに URL は出さない（URL に {@code password=} を書けるため）。出すのは sslmode の値だけ。
 */
@Configuration(proxyBeanMethods = false)
public class DatabaseTls {

    private static final String PREFIX = "jdbc:postgresql:";
    private static final Set<String> LOCAL_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");

    /** 証明書を確かめる、このアプリで使ってよい作り方（無し＝既定の LibPQFactory）。ほかは確かめないものがありうるので止める。 */
    private static final Set<String> ALLOWED_FACTORIES = Set.of("org.postgresql.ssl.LibPQFactory",
            "org.postgresql.ssl.DefaultJavaSSLFactory");

    /**
     * DataSource の Bean を作った直後（まだ DB につないでいない）に確かめる。SQL の初期化・移行より前。
     * 環境の値でなく Bean の実物（`spring.datasource.hikari.*` の bind が済んだ後の URL と、ドライバに渡る properties）を見る。
     * 順番のない BeanPostProcessor なので、bind（PriorityOrdered）より後に流れる（reviewer の指摘 Y1 の案A）。
     */
    @Bean
    static BeanPostProcessor databaseTlsCheck(Environment environment) {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessBeforeInitialization(Object bean, String beanName) {
                if (bean instanceof DataSource dataSource) {
                    String problem = problem(dataSource, environment.getProperty("spring.datasource.url"));
                    if (problem != null) {
                        throw new IllegalStateException(problem);
                    }
                }
                return bean;
            }
        };
    }

    static String problem(DataSource dataSource, String configuredUrl) {
        if (dataSource instanceof HikariDataSource hikari) {
            return problem(hikari.getJdbcUrl(), hikari.getDataSourceProperties());
        }
        // Hikari でなければ実物の値を読めない。PostgreSQL につなぐ設定なら閉じる側に倒す
        if (configuredUrl != null && configuredUrl.startsWith(PREFIX)) {
            return "DB_URL: the TLS settings of " + dataSource.getClass().getSimpleName()
                    + " cannot be checked; use the default HikariDataSource (docs/deploy.md §4)";
        }
        return null;
    }

    static String problem(String url) {
        return problem(url, new Properties());
    }

    /**
     * 問題が無ければ null。あれば、DB_URL で始まり、何をどう直すかを書いたメッセージ。
     * {@code info} はドライバに渡る properties（Hikari の `data-source-properties`）。URL に無い項目はここから効く。
     */
    static String problem(String url, Properties info) {
        if (url == null || !url.startsWith(PREFIX)) {
            return null;
        }
        // ドライバ自身の解析で読む（名前の大小・同じ名前の2度書き・エンコード・info との重なりの扱いをドライバとずらさない）
        Properties props = Driver.parseURL(url, info);
        if (props == null) {
            return "DB_URL: the PostgreSQL URL cannot be parsed";
        }
        if (isLocal(props.getProperty("PGHOST", ""))) {
            return null;
        }
        String mode = props.getProperty("sslmode");
        if (!"verify-full".equals(mode)) {
            return "DB_URL: sslmode must be verify-full (it is " + (mode == null ? "not set" : "'" + safe(mode) + "'")
                    + ")" + (mode == null ? typoHint(url) : "")
                    + ". Use ?sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory (docs/deploy.md §3)";
        }
        String factory = props.getProperty("sslfactory");
        if (factory != null && !ALLOWED_FACTORIES.contains(factory)) {
            return "DB_URL: sslfactory must be org.postgresql.ssl.DefaultJavaSSLFactory or LibPQFactory (others may skip certificate checks; docs/deploy.md §3)";
        }
        if (props.getProperty("sslhostnameverifier") != null) {
            return "DB_URL: sslhostnameverifier must not be set (verify-full checks the host name itself; docs/deploy.md §3)";
        }
        return null;
    }

    /** どのホストも手元のときだけ true（複数のホストは , で区切られる）。 */
    private static boolean isLocal(String hosts) {
        if (hosts.isEmpty()) {
            return false;
        }
        for (String host : hosts.split(",")) {
            if (!LOCAL_HOSTS.contains(host.toLowerCase(Locale.ROOT))) {
                return false;
            }
        }
        return true;
    }

    /**
     * URL に sslmode と書いてあるのにドライバが読めないときの、ありがちな書き違い（2026-12-29 に Render で `??` が起きた＝docs/deploy.md §9）。
     * 何が違いそうかだけを返し、URL は出さない。
     */
    static String typoHint(String url) {
        if (!url.toLowerCase(Locale.ROOT).contains("sslmode")) {
            return "";
        }
        java.util.List<String> hints = new java.util.ArrayList<>();
        if (url.contains("??")) {
            hints.add("'?' appears twice");
        }
        int q = url.indexOf('?');
        if (q < 0) {
            hints.add("there is no '?' before the settings");
        }
        if (url.chars().anyMatch((c) -> c > 0x7E)) {
            hints.add("it contains non-ASCII characters such as full-width ？＆＝");
        }
        if (url.chars().anyMatch(Character::isWhitespace)) {
            hints.add("it contains spaces or line breaks");
        }
        if (!url.contains("sslmode")) {
            hints.add("the name must be lowercase sslmode");
        }
        // URL の値の部分（パスワードなど）にも当たりうるので、確かな原因でなく「ありうる原因」として書く（reviewer の指摘 Y4 の案A）
        return ": the URL mentions sslmode but the driver does not read it"
                + (hints.isEmpty() ? "" : " (possible causes: " + String.join("; ", hints) + ")");
    }

    /** sslmode の値は決まった語のはず。違う値はそのまま出さず、短く切って英数字と - だけにする。 */
    private static String safe(String value) {
        String s = value.replaceAll("[^A-Za-z0-9-]", "?");
        return s.length() > 20 ? s.substring(0, 20) + "..." : s;
    }
}
