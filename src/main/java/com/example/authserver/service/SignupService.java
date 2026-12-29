package com.example.authserver.service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.regex.Pattern;

import com.example.authserver.data.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * 誰でも登録できる画面の中身（docs/deploy.md §10。2026-12-28 利用者判断）。入力は利用者名とパスワードだけ。
 * 守りは、送り元ごとの回数制限（{@link SignupRateLimiter}）・登録した利用者の数の上限・30日ほどで自動で消す（次の PR）。
 * 利用者名が使われていることは画面で分かる（そう決めた）。
 */
@Service
public class SignupService {

    private static final Logger log = LoggerFactory.getLogger(SignupService.class);

    /** 小文字・数字・_・- の3〜32文字。大文字を許さない（見た目が同じ別の利用者を作らせない）。内部 ID（36文字の UUID）の形にもならない */
    static final Pattern USERNAME = Pattern.compile("[a-z0-9_-]{3,32}");

    public enum Outcome { CREATED, RATE_LIMITED, CLOSED, INVALID_USERNAME, INVALID_PASSWORD, TAKEN }

    public record Result(Outcome outcome, String message) {
    }

    private final SignupRateLimiter rateLimiter;
    private final PasswordValidationService passwordValidation;
    private final PasswordEncoder passwordEncoder;
    private final UserRepository users;
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final long maxUsers;
    private Instant lastCapWarning;

    public SignupService(SignupRateLimiter rateLimiter, PasswordValidationService passwordValidation,
            PasswordEncoder passwordEncoder, UserRepository users, JdbcTemplate jdbc, ObjectProvider<Clock> clock,
            @Value("${app.signup.max-users:100}") long maxUsers) {
        this.rateLimiter = rateLimiter;
        this.passwordValidation = passwordValidation;
        this.passwordEncoder = passwordEncoder;
        this.users = users;
        this.jdbc = jdbc;
        this.clock = clock.getIfAvailable(Clock::systemUTC);
        this.maxUsers = maxUsers;
    }

    /**
     * 登録する。順番に意味がある：回数制限はパスワードの計算（重い）より前に数える。上限の数えと追加は1つずつ（1台で動かす前提）。
     * 追加は INSERT だけ：JPA の save は、既にある利用者名だと上書き（merge）になり、他人のパスワードを書き換えてしまう。
     */
    public synchronized Result signUp(String clientKey, String username, String password, String confirmPassword) {
        if (!rateLimiter.tryAcquire(clientKey)) {
            // ログは SignupRateLimiter が窓ごとに1回だけ出す
            return new Result(Outcome.RATE_LIMITED, "Too many attempts. Please try again later.");
        }
        if (users.countBySignedUpAtIsNotNull() >= maxUsers) {
            // 断るたびには出さない（1時間に1回。送り元が多いとログを増やせてしまう）
            Instant now = clock.instant();
            if (lastCapWarning == null || !now.isBefore(lastCapWarning.plus(Duration.ofHours(1)))) {
                lastCapWarning = now;
                log.warn("sign-up: the cap of {} users is reached", maxUsers);
            }
            return new Result(Outcome.CLOSED, "Sign-up is closed for now. Please try again later.");
        }
        if (username == null || !USERNAME.matcher(username).matches()) {
            return new Result(Outcome.INVALID_USERNAME,
                    "Username must be 3 to 32 characters: lowercase letters, digits, '_' or '-'.");
        }
        var validation = passwordValidation.validate(password, confirmPassword, username);
        if (!validation.isValid()) {
            return new Result(Outcome.INVALID_PASSWORD, validation.errorMessage());
        }
        if (users.existsById(username)) {
            return new Result(Outcome.TAKEN, "This username is already taken.");
        }
        try {
            jdbc.update("INSERT INTO users (username, id, password, enabled, signed_up_at) VALUES (?, ?, ?, ?, ?)",
                    username, UUID.randomUUID().toString(), passwordEncoder.encode(password), true,
                    OffsetDateTime.ofInstant(clock.instant(), ZoneOffset.UTC));
        } catch (DuplicateKeyException e) {
            // 確かめた後に、別の経路で同じ名前が作られた
            return new Result(Outcome.TAKEN, "This username is already taken.");
        }
        log.info("sign-up: a user was created");
        return new Result(Outcome.CREATED, null);
    }
}
