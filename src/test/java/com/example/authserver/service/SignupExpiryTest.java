package com.example.authserver.service;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 登録から30日たった利用者と、その人に結びついた行を消す（docs/deploy.md §12・docs/adr/0001-public-signup.md）。
 * 「しないこと」：登録の画面から作っていない利用者・30日たっていない利用者・ほかの人の行は消さない。
 * 自分の H2 を使う（共有の DB の行を消して、ほかのテストの順番で結果が変わらないように。CloudSettingsTest と同じ）。
 */
@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:signup-expiry;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH")
@DirtiesContext
class SignupExpiryTest {

    @Autowired
    SignupExpiryService expiry;

    @Autowired
    JdbcTemplate jdbc;

    @BeforeEach
    void clean() {
        for (String t : new String[] {"oauth2_rotated_refresh_token", "oauth2_authorization", "oauth2_authorization_consent", "user_credentials",
                "user_entities", "password_reset_token"}) {
            jdbc.update("DELETE FROM " + t);
        }
        jdbc.update("DELETE FROM users WHERE username LIKE 'exp-%'");
    }

    @Test
    void 登録から30日たった利用者と結びついた行を消し_ほかは残す() {
        Instant now = Instant.now();
        user("exp-old", "id-old", now.minus(Duration.ofDays(31)));
        user("exp-young", "id-young", now.minus(Duration.ofDays(29)));
        user("exp-dev", "id-dev", null);   // 登録の画面から作っていない（開発用のデモ利用者など）
        for (String id : new String[] {"id-old", "id-young", "id-dev"}) {
            related(id);
        }
        jdbc.update("INSERT INTO password_reset_token (token_hash, username, expires_at) VALUES (?, ?, ?)", "h-old", "exp-old", ts(now.plusSeconds(600)));
        jdbc.update("INSERT INTO password_reset_token (token_hash, username, expires_at) VALUES (?, ?, ?)", "h-young", "exp-young", ts(now.plusSeconds(600)));

        assertThat(expiry.deleteExpired()).isEqualTo(1);

        assertThat(count("users", "username", "exp-old")).isZero();
        assertThat(count("oauth2_authorization", "principal_name", "id-old")).isZero();
        assertThat(count("oauth2_rotated_refresh_token", "authorization_id", "auth-id-old")).isZero();
        assertThat(count("oauth2_authorization_consent", "principal_name", "id-old")).isZero();
        assertThat(count("user_entities", "name", "id-old")).isZero();
        assertThat(count("user_credentials", "user_entity_user_id", "ue-id-old")).isZero();
        assertThat(count("password_reset_token", "username", "exp-old")).isZero();

        for (String id : new String[] {"id-young", "id-dev"}) {
            assertThat(count("users", "id", id)).as(id).isOne();
            assertThat(count("oauth2_authorization", "principal_name", id)).as(id).isOne();
            assertThat(count("oauth2_rotated_refresh_token", "authorization_id", "auth-" + id)).as(id).isOne();
            assertThat(count("oauth2_authorization_consent", "principal_name", id)).as(id).isOne();
            assertThat(count("user_entities", "name", id)).as(id).isOne();
            assertThat(count("user_credentials", "user_entity_user_id", "ue-" + id)).as(id).isOne();
        }
        assertThat(count("password_reset_token", "username", "exp-young")).isOne();
        // もう一度流しても、何も消さない
        assertThat(expiry.deleteExpired()).isZero();
    }

    @Test
    void 選んだ後に登録し直された行や条件から外れた行は消さない() {
        Instant now = Instant.now();
        Timestamp cutoff = ts(now.minus(SignupExpiryService.RETENTION));
        // 選んだ時は古い利用者だったが、消す前に消されて、同じ名前で別人が登録し直した（内部 ID が違う）
        user("exp-again", "id-new", now.minus(Duration.ofDays(1)));
        related("id-new");
        assertThat(expiry.delete("exp-again", "id-old", cutoff)).isFalse();
        // 内部 ID は同じだが、登録の日時が新しくなっている・登録の画面から作った印が無い
        assertThat(expiry.delete("exp-again", "id-new", cutoff)).isFalse();
        user("exp-dev2", "id-dev2", null);
        assertThat(expiry.delete("exp-dev2", "id-dev2", cutoff)).isFalse();
        assertThat(count("users", "id", "id-new")).isOne();
        assertThat(count("oauth2_authorization", "principal_name", "id-new")).isOne();
        assertThat(count("users", "id", "id-dev2")).isOne();
    }

    private void user(String username, String id, Instant signedUpAt) {
        jdbc.update("INSERT INTO users (username, id, password, enabled, signed_up_at) VALUES (?, ?, ?, ?, ?)", username, id, "{bcrypt}x", true,
                signedUpAt == null ? null : ts(signedUpAt));
    }

    private void related(String id) {
        jdbc.update("INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type) VALUES (?, ?, ?, ?)",
                "auth-" + id, "client", id, "authorization_code");
        jdbc.update("INSERT INTO oauth2_rotated_refresh_token (token_hash, authorization_id, expires_at) VALUES (?, ?, ?)", "rt-" + id, "auth-" + id,
                ts(Instant.now().plusSeconds(600)));
        jdbc.update("INSERT INTO oauth2_authorization_consent (registered_client_id, principal_name, authorities) VALUES (?, ?, ?)", "client", id,
                "SCOPE_openid");
        jdbc.update("INSERT INTO user_entities (id, name, display_name) VALUES (?, ?, ?)", "ue-" + id, id, id);
        jdbc.update("INSERT INTO user_credentials (credential_id, user_entity_user_id, public_key, backup_eligible, backup_state, label) "
                + "VALUES (?, ?, ?, ?, ?, ?)", "cred-" + id, "ue-" + id, new byte[] {1}, false, false, "key");
    }

    private int count(String table, String column, String value) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM " + table + " WHERE " + column + " = ?", Integer.class, value);
    }

    private static Timestamp ts(Instant i) {
        return Timestamp.from(i);
    }
}
