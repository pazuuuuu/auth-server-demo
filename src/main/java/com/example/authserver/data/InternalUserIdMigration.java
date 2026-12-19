package com.example.authserver.data;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.UUID;

/**
 * 内部 ID の無い DB（v0.19 まで）を、今の形に移す（docs/harness.md §7.14・Q4 の D3 案A）。何度動かしても同じ結果になる。
 * <ol>
 *   <li>id の無い利用者に、ランダムな UUID を入れる</li>
 *   <li>パスキーの利用者（user_entities.name）を、利用者名から内部 ID に書き換える（登録済みのパスキーで今までどおりログインできる）</li>
 *   <li>利用者名で保存された利用者の認可・同意（principal_name）を消す（内部 ID の行・client_credentials の認可は残す）。保存した JSON にも利用者名が入っているので書き換えない
 *       （利用者はもう一度ログインし、同意する）</li>
 *   <li>id を NOT NULL にする</li>
 * </ol>
 * JdbcTemplate は schema.sql の後にできるので、この Bean も schema.sql の後・画面を受け付ける前に動く。
 */
@Component
public class InternalUserIdMigration {

    private static final Logger log = LoggerFactory.getLogger(InternalUserIdMigration.class);

    public InternalUserIdMigration(JdbcTemplate jdbc, TransactionTemplate transactions) {
        migrate(jdbc, transactions);
    }

    static void migrate(JdbcTemplate jdbc, TransactionTemplate transactions) {
        transactions.executeWithoutResult((status) -> {
            List<String> missing = jdbc.queryForList("SELECT username FROM users WHERE id IS NULL", String.class);
            for (String username : missing) {
                jdbc.update("UPDATE users SET id = ? WHERE username = ? AND id IS NULL", UUID.randomUUID().toString(), username);
            }
            int passkeys = jdbc.update("UPDATE user_entities SET name = (SELECT u.id FROM users u WHERE u.username = user_entities.name)"
                    + " WHERE name IN (SELECT username FROM users) AND name NOT IN (SELECT id FROM users)");
            // 起動のたびに動くので、消すのは利用者名を指す行だけ。内部 ID を指す行と、クライアントの認可（client_credentials の
            // principal_name は client_id。利用者名と同じ名前でも）は残す
            String byUsername = "principal_name IN (SELECT username FROM users) AND principal_name NOT IN (SELECT id FROM users)";
            String userAuthorizations = byUsername + " AND authorization_grant_type <> 'client_credentials'";
            jdbc.update("DELETE FROM oauth2_rotated_refresh_token WHERE authorization_id IN (SELECT id FROM oauth2_authorization WHERE "
                    + userAuthorizations + ")");
            int authorizations = jdbc.update("DELETE FROM oauth2_authorization WHERE " + userAuthorizations);
            int consents = jdbc.update("DELETE FROM oauth2_authorization_consent WHERE " + byUsername);
            if (!missing.isEmpty() || passkeys + authorizations + consents > 0) {
                log.info("Internal user IDs: assigned {}, passkey users moved {}, authorizations removed {}, consents removed {}",
                        missing.size(), passkeys, authorizations, consents);
            }
        });
        jdbc.execute("ALTER TABLE users ALTER COLUMN id SET NOT NULL");
    }
}
