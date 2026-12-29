package com.example.authserver.service;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * 誰でも登録できる画面の、送り元ごとの回数制限（docs/deploy.md §10）。1時間に {@code app.signup.attempts-per-hour} 回まで。
 * 数えるのは登録の送信（成功も失敗も）。メモリに持つので、再起動で数え直しになる（守りの残りは全体の上限）。
 * 覚えておく送り元の数にも上限があり、あふれたら新しい送り元を断る（メモリを使い切らない。開く向きには倒さない）。
 */
@Component
public class SignupRateLimiter {

    static final Duration WINDOW = Duration.ofHours(1);
    static final int MAX_TRACKED = 10_000;

    private final int maxAttempts;
    private final int maxTracked;
    private final Clock clock;
    private final Map<String, Window> windows = new HashMap<>();

    private record Window(Instant start, int count) {
    }

    @Autowired
    public SignupRateLimiter(@Value("${app.signup.attempts-per-hour:10}") int maxAttempts, ObjectProvider<Clock> clock) {
        this(maxAttempts, MAX_TRACKED, clock.getIfAvailable(Clock::systemUTC));
    }

    SignupRateLimiter(int maxAttempts, int maxTracked, Clock clock) {
        if (maxAttempts < 1) {
            throw new IllegalArgumentException("app.signup.attempts-per-hour must be at least 1");
        }
        this.maxAttempts = maxAttempts;
        this.maxTracked = maxTracked;
        this.clock = clock;
    }

    /** 1回分を数える。上限を超えていれば数えずに false。 */
    public synchronized boolean tryAcquire(String key) {
        Instant now = clock.instant();
        Window current = windows.get(key);
        if (current == null || !now.isBefore(current.start().plus(WINDOW))) {
            if (current == null && windows.size() >= maxTracked) {
                windows.values().removeIf((w) -> !now.isBefore(w.start().plus(WINDOW)));
                if (windows.size() >= maxTracked) {
                    return false;
                }
            }
            windows.put(key, new Window(now, 1));
            return true;
        }
        if (current.count() >= maxAttempts) {
            return false;
        }
        windows.put(key, new Window(current.start(), current.count() + 1));
        return true;
    }

    /**
     * 送り元のアドレスを数える単位にする。IPv4 はそのまま、IPv6 は先頭の /64（1つの回線の中でアドレスを変えて回数を逃れられないように）。
     * アドレスの形でなければ、そのまま使う（名前を引きに行かない）。
     */
    public static String clientKey(String remoteAddr) {
        if (remoteAddr == null || remoteAddr.isEmpty()) {
            return "unknown";
        }
        if (remoteAddr.indexOf(':') < 0) {
            return remoteAddr;
        }
        String literal = remoteAddr.startsWith("[") && remoteAddr.endsWith("]")
                ? remoteAddr.substring(1, remoteAddr.length() - 1) : remoteAddr;
        if (!literal.matches("[0-9A-Fa-f:.%a-zA-Z0-9]+")) {
            return remoteAddr;
        }
        try {
            byte[] bytes = InetAddress.getByName(literal).getAddress();
            if (bytes.length == 16) {
                return HexFormat.of().formatHex(Arrays.copyOf(bytes, 8)) + "::/64";
            }
            return InetAddress.getByAddress(bytes).getHostAddress();
        } catch (UnknownHostException e) {
            return remoteAddr;
        }
    }
}
