package com.example.authserver.service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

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

    @Test
    void 窓が過ぎれば数え直す() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(2, 100, 100, 100, clock);
        limiter.recordFailure("frank", "192.0.2.1");
        limiter.recordFailure("frank", "192.0.2.1");
        assertThat(limiter.isBlocked("frank", "192.0.2.1")).isTrue();
        now.set(now.get().plus(LoginAttemptLimiter.WINDOW).minusSeconds(1));
        assertThat(limiter.isBlocked("frank", "192.0.2.1")).isTrue();
        now.set(now.get().plus(Duration.ofSeconds(1)));
        assertThat(limiter.isBlocked("frank", "192.0.2.1")).isFalse();
    }

    @Test
    void 覚えておく数があふれたら新しい鍵は数えず_数えている鍵は止めたまま() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(1, 100, 100, 2, clock);
        limiter.recordFailure("a", "192.0.2.1");
        limiter.recordFailure("b", "192.0.2.1");
        limiter.recordFailure("c", "192.0.2.1");
        assertThat(limiter.isBlocked("a", "192.0.2.1")).isTrue();
        assertThat(limiter.isBlocked("c", "192.0.2.1")).as("あふれた後の鍵は数えない（ログインできなくする向きに倒さない）").isFalse();
    }

    @Test
    void 長い利用者名は切って数える() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(1, 100, 100, 100, clock);
        String base = "x".repeat(LoginAttemptLimiter.MAX_USERNAME_LENGTH);
        limiter.recordFailure(base + "1", "192.0.2.1");
        assertThat(limiter.isBlocked(base + "2", "192.0.2.1")).isTrue();
    }

    @Test
    void 上限が1未満なら起動しない() {
        assertThatThrownBy(() -> new LoginAttemptLimiter(0, 1, 1, 10, clock))
                .hasMessageContaining("app.login.max-failures-per-user-and-client");
        assertThatThrownBy(() -> new LoginAttemptLimiter(1, 1, 0, 10, clock))
                .hasMessageContaining("app.login.max-failures-per-user");
    }
}
