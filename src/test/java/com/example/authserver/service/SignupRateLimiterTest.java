package com.example.authserver.service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SignupRateLimiterTest {

    private static final Instant T0 = Instant.parse("2026-12-29T00:00:00Z");

    private static final class MutableClock extends Clock {
        Instant now = T0;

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
            return now;
        }
    }

    @Test
    void 上限の回数までは通しそれを超えたら断り_ほかの送り元は数えない() {
        SignupRateLimiter limiter = new SignupRateLimiter(3, 100, new MutableClock());
        assertThat(limiter.tryAcquire("a")).isTrue();
        assertThat(limiter.tryAcquire("a")).isTrue();
        assertThat(limiter.tryAcquire("a")).isTrue();
        assertThat(limiter.tryAcquire("a")).as("4回目").isFalse();
        assertThat(limiter.tryAcquire("a")).as("断った回は数えない＝ずっと断る").isFalse();
        assertThat(limiter.tryAcquire("b")).as("別の送り元").isTrue();
    }

    @Test
    void 一時間たつまでは断り続け_たったら数え直す() {
        MutableClock clock = new MutableClock();
        SignupRateLimiter limiter = new SignupRateLimiter(1, 100, clock);
        assertThat(limiter.tryAcquire("a")).isTrue();
        clock.now = T0.plus(Duration.ofHours(1)).minusSeconds(1);
        assertThat(limiter.tryAcquire("a")).as("1時間の1秒前").isFalse();
        clock.now = T0.plus(Duration.ofHours(1));
        assertThat(limiter.tryAcquire("a")).as("ちょうど1時間").isTrue();
        assertThat(limiter.tryAcquire("a")).isFalse();
    }

    @Test
    void 覚える送り元があふれたら新しい送り元を断り_古いものが切れたら空ける() {
        MutableClock clock = new MutableClock();
        SignupRateLimiter limiter = new SignupRateLimiter(5, 2, clock);
        assertThat(limiter.tryAcquire("a")).isTrue();
        assertThat(limiter.tryAcquire("b")).isTrue();
        assertThat(limiter.tryAcquire("c")).as("あふれた＝開く向きに倒さない").isFalse();
        assertThat(limiter.tryAcquire("a")).as("覚えている送り元はそのまま数える").isTrue();
        clock.now = T0.plus(Duration.ofHours(1));
        assertThat(limiter.tryAcquire("c")).as("切れたものを捨てて空ける").isTrue();
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void 断ったことのログは送り元ごと窓ごとに一回だけ出す(CapturedOutput output) {
        MutableClock clock = new MutableClock();
        SignupRateLimiter limiter = new SignupRateLimiter(1, 1, clock);
        limiter.tryAcquire("a");
        for (int i = 0; i < 3; i++) {
            limiter.tryAcquire("a");
            limiter.tryAcquire("b"); // あふれ
        }
        assertThat(output.getOut().split("too many attempts from one client", -1)).as("1回だけ").hasSize(2);
        assertThat(output.getOut().split("refusing new clients", -1)).as("あふれも1回だけ").hasSize(2);
        clock.now = T0.plus(Duration.ofHours(1));
        limiter.tryAcquire("a");
        limiter.tryAcquire("a");
        assertThat(output.getOut().split("too many attempts from one client", -1)).as("次の窓でまた1回").hasSize(3);
    }

    @Test
    void 回数は一回以上でなければ起動しない() {
        assertThatThrownBy(() -> new SignupRateLimiter(0, 10, new MutableClock()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("app.signup.attempts-per-hour");
    }

    @Test
    void 送り元の単位はIPv4はそのままIPv6は先頭の64ビット() {
        assertThat(SignupRateLimiter.clientKey("203.0.113.7")).isEqualTo("203.0.113.7");
        assertThat(SignupRateLimiter.clientKey("2001:db8:1:2:aaaa::1"))
                .isEqualTo(SignupRateLimiter.clientKey("2001:db8:1:2:bbbb:cccc:dddd:eeee"))
                .isEqualTo("20010db800010002::/64");
        assertThat(SignupRateLimiter.clientKey("[2001:db8:1:2::1]")).isEqualTo("20010db800010002::/64");
        assertThat(SignupRateLimiter.clientKey("2001:db8:1:3::1")).as("別の /64").isNotEqualTo("20010db800010002::/64");
        assertThat(SignupRateLimiter.clientKey(null)).isEqualTo("unknown");
        assertThat(SignupRateLimiter.clientKey("not an address")).as("名前を引きに行かない").isEqualTo("not an address");
        assertThat(SignupRateLimiter.clientKey("g::1")).as("英字で始まる＝数値のアドレスの形でない。そのまま返す").isEqualTo("g::1");
        assertThat(SignupRateLimiter.clientKey(".:1")).as(". で始まる").isEqualTo(".:1");
        assertThat(SignupRateLimiter.clientKey("fe80::1%1")).as("スコープ付き（番号）").endsWith("::/64");
    }
}
