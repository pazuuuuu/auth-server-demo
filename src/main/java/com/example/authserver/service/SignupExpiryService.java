package com.example.authserver.service;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 登録の画面から作った利用者を、登録から {@link #RETENTION} たったら消す（docs/deploy.md §12・docs/adr/0001-public-signup.md）。
 * 消すのは `users.signed_up_at` がある利用者だけ（開発用のデモ利用者などは消さない）。
 * <p>
 * 利用者と一緒に、その利用者に結びついた行も消す。どれも内部 ID（`users.id`）か利用者名で引く：
 * <ul>
 * <li>認可の記録（`oauth2_authorization`。`principal_name`＝内部 ID）と、回したリフレッシュトークン（`oauth2_rotated_refresh_token`）</li>
 * <li>同意（`oauth2_authorization_consent`）</li>
 * <li>パスキー（`user_entities`。`name`＝内部 ID。と `user_credentials`）</li>
 * <li>再設定のトークン（`password_reset_token`。利用者名で引く。残すと、同じ名前で登録し直した別人に効く）</li>
 * </ul>
 * 同じ利用者名で登録し直すと、内部 ID は新しくなる（`sub` を使い回さない）。
 * 1人ずつ1つのトランザクションで消す（途中で落ちても、その人の行は残るか全部消えるかのどちらか。次の回にやり直す）。
 * ログには消した人数だけを出す（利用者名は出さない）。
 * <p>
 * 持ち主のいない行も、同じ回に掃除する（{@link #deleteOrphans()}。reviewer の指摘 Y1）。消した時点でログインしていたセッションは
 * メモリに残るので、消した後にそのセッションで新しい認可・同意（とパスキー）を作れる。その行は利用者の行が無いので、
 * 上の SELECT に当たらず、残り続けていた。
 */
@Service
public class SignupExpiryService {

    /** 画面の「Accounts are deleted after about 30 days」と合わせる（signup.html）。 */
    public static final Duration RETENTION = Duration.ofDays(30);

    private static final Logger log = LoggerFactory.getLogger(SignupExpiryService.class);

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final Clock clock;

    public SignupExpiryService(JdbcTemplate jdbc, PlatformTransactionManager transactionManager, ObjectProvider<Clock> clock) {
        this.jdbc = jdbc;
        this.tx = new TransactionTemplate(transactionManager);
        this.clock = clock.getIfAvailable(Clock::systemUTC);
    }

    /** @return 消した利用者の数 */
    public int deleteExpired() {
        Timestamp cutoff = Timestamp.from(clock.instant().minus(RETENTION));
        List<String[]> expired = jdbc.query("SELECT username, id FROM users WHERE signed_up_at IS NOT NULL AND signed_up_at < ?",
                (rs, n) -> new String[] {rs.getString(1), rs.getString(2)}, cutoff);
        int deleted = 0;
        for (String[] user : expired) {
            try {
                Boolean done = tx.execute(status -> delete(user[0], user[1], cutoff));
                if (Boolean.TRUE.equals(done)) {
                    deleted++;
                }
            } catch (RuntimeException e) {
                // 1人で落ちても、ほかの人は消す。次の回にやり直す（利用者名はログに出さない）
                log.warn("signup expiry: could not delete an expired account ({})", e.getClass().getSimpleName());
            }
        }
        if (deleted > 0) {
            log.info("signup expiry: deleted {} account(s) older than {} days", deleted, RETENTION.toDays());
        }
        try {
            int orphans = tx.execute(status -> deleteOrphans());
            if (orphans > 0) {
                log.info("signup expiry: deleted {} row(s) whose user no longer exists", orphans);
            }
        } catch (RuntimeException e) {
            log.warn("signup expiry: could not delete rows whose user no longer exists ({})", e.getClass().getSimpleName());
        }
        return deleted;
    }

    /**
     * 持ち主（`users.id`）のいない、利用者に結びつく行を消す。認可は `authorization_code` の種類だけを見る（許す種類を並べる形。
     * reviewer 2周目の指摘 Y1 の案A）：`client_credentials` やデバイスフローのやりかけの認可は `principal_name` が client_id なので、
     * 知らない種類の行は残す向きに倒す。リフレッシュトークンで回しても、認可の種類は最初の `authorization_code` のまま。
     * `NOT IN` にしているのは、`users.id` に NULL がある間（内部 ID を振る前の古い DB）は何も消さないため（`NOT EXISTS` だと全部消える）。
     *
     * @return 消した行の数
     */
    int deleteOrphans() {
        int n = 0;
        String noOwner = "principal_name NOT IN (SELECT id FROM users)";
        String userGrant = " AND authorization_grant_type = 'authorization_code'";
        n += jdbc.update("DELETE FROM oauth2_rotated_refresh_token WHERE authorization_id IN (SELECT id FROM oauth2_authorization WHERE "
                + noOwner + userGrant + ")");
        n += jdbc.update("DELETE FROM oauth2_authorization WHERE " + noOwner + userGrant);
        n += jdbc.update("DELETE FROM oauth2_authorization_consent WHERE " + noOwner);
        n += jdbc.update("DELETE FROM user_credentials WHERE user_entity_user_id IN (SELECT id FROM user_entities WHERE name NOT IN (SELECT id FROM users))");
        n += jdbc.update("DELETE FROM user_entities WHERE name NOT IN (SELECT id FROM users)");
        return n;
    }

    /** 1人分を消す（package-private：選んだ後に行が変わった場合をテストから直接確かめる）。 */
    boolean delete(String username, String id, Timestamp cutoff) {
        // 先に利用者を消す（条件をもう一度確かめる：選んだ後に登録し直された・消された行には触らない）
        int users = jdbc.update("DELETE FROM users WHERE username = ? AND id = ? AND signed_up_at IS NOT NULL AND signed_up_at < ?",
                username, id, cutoff);
        if (users != 1) {
            return false;
        }
        jdbc.update("DELETE FROM oauth2_rotated_refresh_token WHERE authorization_id IN "
                + "(SELECT id FROM oauth2_authorization WHERE principal_name = ?)", id);
        jdbc.update("DELETE FROM oauth2_authorization WHERE principal_name = ?", id);
        jdbc.update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", id);
        jdbc.update("DELETE FROM user_credentials WHERE user_entity_user_id IN (SELECT id FROM user_entities WHERE name = ?)", id);
        jdbc.update("DELETE FROM user_entities WHERE name = ?", id);
        jdbc.update("DELETE FROM password_reset_token WHERE username = ?", username);
        return true;
    }
}
