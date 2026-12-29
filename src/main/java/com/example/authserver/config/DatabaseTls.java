package com.example.authserver.config;

import java.util.Locale;
import java.util.Properties;
import java.util.Set;

import javax.sql.DataSource;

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

    /** DataSource の Bean を作った直後（まだ DB につないでいない）に確かめる。SQL の初期化・移行より前。 */
    @Bean
    static BeanPostProcessor databaseTlsCheck(Environment environment) {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessBeforeInitialization(Object bean, String beanName) {
                if (bean instanceof DataSource) {
                    String problem = problem(environment.getProperty("spring.datasource.url"));
                    if (problem != null) {
                        throw new IllegalStateException(problem);
                    }
                }
                return bean;
            }
        };
    }

    /** 問題が無ければ null。あれば、DB_URL で始まり、何をどう直すかを書いたメッセージ。 */
    static String problem(String url) {
        if (url == null || !url.startsWith(PREFIX)) {
            return null;
        }
        // ドライバ自身の解析で読む（名前の大小・同じ名前の2度書き・エンコードの扱いをドライバとずらさない）
        Properties props = Driver.parseURL(url, null);
        if (props == null) {
            return "DB_URL: the PostgreSQL URL cannot be parsed";
        }
        if (isLocal(props.getProperty("PGHOST", ""))) {
            return null;
        }
        String mode = props.getProperty("sslmode");
        if (!"verify-full".equals(mode)) {
            return "DB_URL: sslmode must be verify-full (it is " + (mode == null ? "not set" : "'" + safe(mode) + "'")
                    + "). Use ?sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory (docs/deploy.md §3)";
        }
        String factory = props.getProperty("sslfactory");
        if (factory != null && factory.endsWith("NonValidatingFactory")) {
            return "DB_URL: sslfactory must not skip certificate checks. Use org.postgresql.ssl.DefaultJavaSSLFactory (docs/deploy.md §3)";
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

    /** sslmode の値は決まった語のはず。違う値はそのまま出さず、短く切って英数字と - だけにする。 */
    private static String safe(String value) {
        String s = value.replaceAll("[^A-Za-z0-9-]", "?");
        return s.length() > 20 ? s.substring(0, 20) + "..." : s;
    }
}
