package com.example.authserver.service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * パスワードのログインの、失敗の回数の制限（docs/deploy.md §11）。1時間の窓で、失敗を3つの単位で数える：
 * <ul>
 * <li>利用者名と送り元の組：{@code app.login.max-failures-per-user-and-client}（1人の攻撃者が1人のパスワードを当て続けない）</li>
 * <li>送り元：{@code app.login.max-failures-per-client}（1つの送り元から、利用者名を変えて当て続けない）</li>
 * <li>利用者名：{@code app.login.max-failures-per-user}（送り元を変えて1人を狙わない。大きめにして、他人が本人を締め出しにくくする）</li>
 * </ul>
 * どれかが上限に達していたら、パスワードを確かめる前に断る（断った分は数えない）。
 * 確かめる前に失敗として1つ数えておき（予約）、成功なら送り元・利用者名の予約を戻して組の数を0に、確かめられなかった（内部の誤り）なら
 * 予約を全部戻す。確かめと数えを1つのロックで行うので、同時に送っても上限を超えて確かめない（reviewer の指摘 Y1）。
 * 利用者がいない名前も同じに数える（いるかどうかを、断り方で分からせない）。メモリに持つので、再起動で数え直しになる。
 * 覚えておく数にも上限があり、あふれたら新しい鍵は数えない（ログインできなくする向きには倒さない。断るのは数えている鍵だけ）。
 */
@Component
public class LoginAttemptLimiter {

    private static final Logger log = LoggerFactory.getLogger(LoginAttemptLimiter.class);

    static final Duration WINDOW = Duration.ofHours(1);
    static final int MAX_TRACKED = 10_000;
    /** 利用者名の欄は何でも送れるので、鍵にする長さを切る（メモリを使わせない） */
    static final int MAX_USERNAME_LENGTH = 64;

    /**
     * 何のパスワードか。利用者名の単位と組の鍵は種類ごとに分ける（どちらの鍵にも種類の印を付ける。ログインの利用者名に
     * 入れ直しの鍵と同じ文字列を入れても、入れ直しの数えには入らない＝reviewer の指摘 R2）。送り元の単位は共有する。
     */
    public enum Kind {
        LOGIN, REAUTHENTICATE
    }

    private final Counter perPair;
    private final Counter perClient;
    private final Counter perUser;
    private final Clock clock;

    @Autowired
    public LoginAttemptLimiter(@Value("${app.login.max-failures-per-user-and-client:10}") int perPair,
            @Value("${app.login.max-failures-per-client:30}") int perClient,
            @Value("${app.login.max-failures-per-user:100}") int perUser, ObjectProvider<Clock> clock) {
        this(perPair, perClient, perUser, MAX_TRACKED, clock.getIfAvailable(Clock::systemUTC));
    }

    LoginAttemptLimiter(int perPair, int perClient, int perUser, int maxTracked, Clock clock) {
        this.perPair = new Counter("app.login.max-failures-per-user-and-client", perPair, maxTracked);
        this.perClient = new Counter("app.login.max-failures-per-client", perClient, maxTracked);
        this.perUser = new Counter("app.login.max-failures-per-user", perUser, maxTracked);
        this.clock = clock;
    }

    /**
     * パスワードを確かめてよいか。どれかの単位で上限に達していれば false（数えない。この窓の間は、正しいパスワードでも断る）。
     * true なら、失敗として1つ数えておく（予約）。確かめた後に {@link #succeeded} か {@link #abandoned} を呼ぶ（失敗なら何もしない）。
     */
    public synchronized boolean tryBegin(Kind kind, String username, String client) {
        Instant now = clock.instant();
        String user = user(kind, username);
        if (perPair.reached(user + "\n" + client, now) || perClient.reached(client, now) || perUser.reached(user, now)) {
            return false;
        }
        perPair.add(user + "\n" + client, now);
        perClient.add(client, now);
        perUser.add(user, now);
        return true;
    }

    /** 成功：組の数を0に、送り元・利用者名は予約だけ戻す（それまでの失敗は残す：当てた後に数を戻して続けられないように）。 */
    public synchronized void succeeded(Kind kind, String username, String client) {
        String user = user(kind, username);
        perPair.reset(user + "\n" + client);
        perClient.subtract(client);
        perUser.subtract(user);
    }

    /** 確かめられなかった（DB が落ちているなど）：予約を全部戻す。 */
    public synchronized void abandoned(Kind kind, String username, String client) {
        String user = user(kind, username);
        perPair.subtract(user + "\n" + client);
        perClient.subtract(client);
        perUser.subtract(user);
    }

    private static String user(Kind kind, String username) {
        String u = username == null ? "" : username;
        return kind.name() + ":" + (u.length() > MAX_USERNAME_LENGTH ? u.substring(0, MAX_USERNAME_LENGTH) : u);
    }

    private static final class Counter {

        private final String property;
        private final int max;
        private final int maxTracked;
        private final Map<String, Window> windows = new HashMap<>();
        private Instant lastOverflowWarning;

        /** warned＝この窓で上限に達したことを、もうログに出したか */
        private record Window(Instant start, int count, boolean warned) {
        }

        Counter(String property, int max, int maxTracked) {
            if (max < 1) {
                throw new IllegalArgumentException(property + " must be at least 1");
            }
            this.property = property;
            this.max = max;
            this.maxTracked = maxTracked;
        }

        boolean reached(String key, Instant now) {
            Window w = windows.get(key);
            if (w == null || !now.isBefore(w.start().plus(WINDOW)) || w.count() < max) {
                return false;
            }
            if (!w.warned()) {
                windows.put(key, new Window(w.start(), w.count(), true));
                log.warn("login: too many failed attempts ({})", property);
            }
            return true;
        }

        void add(String key, Instant now) {
            Window w = windows.get(key);
            if (w != null && now.isBefore(w.start().plus(WINDOW))) {
                windows.put(key, new Window(w.start(), w.count() + 1, w.warned()));
                return;
            }
            if (w == null && windows.size() >= maxTracked) {
                windows.values().removeIf((old) -> !now.isBefore(old.start().plus(WINDOW)));
                if (windows.size() >= maxTracked) {
                    if (lastOverflowWarning == null || !now.isBefore(lastOverflowWarning.plus(WINDOW))) {
                        lastOverflowWarning = now;
                        log.warn("login: {} keys are being tracked for {}; new keys are not counted for now", maxTracked, property);
                    }
                    return;
                }
            }
            windows.put(key, new Window(now, 1, false));
        }

        void reset(String key) {
            windows.remove(key);
        }

        void subtract(String key) {
            Window w = windows.get(key);
            if (w != null && w.count() > 0) {
                windows.put(key, new Window(w.start(), w.count() - 1, w.warned()));
            }
        }
    }
}
