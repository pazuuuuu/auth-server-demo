package com.example.authserver.service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import static com.example.authserver.service.LoginAttemptLimiter.Kind.LOGIN;
import static com.example.authserver.service.LoginAttemptLimiter.Kind.REAUTHENTICATE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LoginAttemptLimiterTest {

    private final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-29T00:00:00Z"));

    private final Clock clock = new Clock() {
        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }
    };

    private static void fail(LoginAttemptLimiter limiter, String user, String client) {
        assertThat(limiter.tryBegin(LOGIN, user, client)).as("確かめてよい").isTrue();
    }

    @Test
    void 窓が過ぎれば数え直す() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(2, 100, 100, 100, clock);
        fail(limiter, "frank", "192.0.2.1");
        fail(limiter, "frank", "192.0.2.1");
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.1")).isFalse();
        now.set(now.get().plus(LoginAttemptLimiter.WINDOW).minusSeconds(1));
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.1")).isFalse();
        now.set(now.get().plus(Duration.ofSeconds(1)));
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.1")).isTrue();
    }

    @Test
    void 確かめる前に予約するので_結果を待たずに続けて送っても上限で止まる() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(2, 100, 100, 100, clock);
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.1")).isTrue();
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.1")).isTrue();
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.1")).as("前の2つの結果がまだでも断る").isFalse();
    }

    @Test
    void 確かめられなかった分は予約を戻す() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(1, 1, 1, 100, clock);
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.1")).isTrue();
        limiter.abandoned(LOGIN, "frank", "192.0.2.1");
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.1")).isTrue();
    }

    @Test
    void 成功しても送り元と利用者名のそれまでの失敗は戻さない() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(100, 3, 3, 100, clock);
        fail(limiter, "a", "192.0.2.1");
        fail(limiter, "b", "192.0.2.1");
        assertThat(limiter.tryBegin(LOGIN, "c", "192.0.2.1")).isTrue();
        limiter.succeeded(LOGIN, "c", "192.0.2.1");
        fail(limiter, "d", "192.0.2.1");
        assertThat(limiter.tryBegin(LOGIN, "e", "192.0.2.1")).as("送り元の失敗は a・b・d の3つ").isFalse();

        fail(limiter, "frank", "192.0.2.10");
        fail(limiter, "frank", "192.0.2.11");
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.12")).isTrue();
        limiter.succeeded(LOGIN, "frank", "192.0.2.12");
        fail(limiter, "frank", "192.0.2.13");
        assertThat(limiter.tryBegin(LOGIN, "frank", "192.0.2.14")).as("利用者名の失敗は3つ").isFalse();
    }

    @Test
    void 覚えておく数があふれたら新しい鍵は数えず_数えている鍵は止めたまま() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(1, 100, 100, 2, clock);
        fail(limiter, "a", "192.0.2.1");
        fail(limiter, "b", "192.0.2.1");
        fail(limiter, "c", "192.0.2.1");
        assertThat(limiter.tryBegin(LOGIN, "a", "192.0.2.1")).isFalse();
        assertThat(limiter.tryBegin(LOGIN, "c", "192.0.2.1")).as("あふれた後の鍵は数えない（ログインできなくする向きに倒さない）").isTrue();
    }

    @Test
    void 長い利用者名は切って数える() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(1, 100, 100, 100, clock);
        String base = "x".repeat(LoginAttemptLimiter.MAX_USERNAME_LENGTH);
        fail(limiter, base + "1", "192.0.2.1");
        assertThat(limiter.tryBegin(LOGIN, base + "2", "192.0.2.1")).isFalse();
    }

    @Test
    void 種類が違えば利用者名の単位は別に数え_送り元は共有する() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(100, 3, 1, 100, clock);
        // ログインの利用者名に、入れ直しの鍵と同じに見える文字列を入れても、入れ直しの数えには入らない
        assertThat(limiter.tryBegin(LOGIN, "REAUTHENTICATE:id-1", "192.0.2.1")).isTrue();
        assertThat(limiter.tryBegin(LOGIN, "id-1", "192.0.2.2")).isTrue();
        assertThat(limiter.tryBegin(REAUTHENTICATE, "id-1", "192.0.2.3")).as("入れ直しの利用者名はまだ0").isTrue();
        assertThat(limiter.tryBegin(REAUTHENTICATE, "id-1", "192.0.2.4")).as("入れ直しの利用者名の上限1").isFalse();
        assertThat(limiter.tryBegin(LOGIN, "other", "192.0.2.1")).isTrue();
        assertThat(limiter.tryBegin(REAUTHENTICATE, "other", "192.0.2.1")).isTrue();
        assertThat(limiter.tryBegin(LOGIN, "another", "192.0.2.1")).as("送り元は種類をまたいで3つ").isFalse();
    }

    @Test
    void 上限が1未満なら起動しない() {
        assertThatThrownBy(() -> new LoginAttemptLimiter(0, 1, 1, 10, clock))
                .hasMessageContaining("app.login.max-failures-per-user-and-client");
        assertThatThrownBy(() -> new LoginAttemptLimiter(1, 1, 0, 10, clock))
                .hasMessageContaining("app.login.max-failures-per-user");
    }
}
