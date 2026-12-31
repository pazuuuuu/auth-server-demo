package com.example.authserver.service;

import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.zip.GZIPInputStream;

@Service
public class PasswordValidationService {

    private static final int MIN_LENGTH = 8;
    private static final int MAX_LENGTH = 64; // NIST recommends at least 64
    /**
     * BCrypt（PasswordEncoder の既定）は UTF-8 で 72 バイトまでしか扱わず、それを超えると encode が例外を投げる（500 になる）。
     * 日本語なら24文字まで。文字数の上限（64）とは別に、ここで断る（docs/harness.md §7.26）
     */
    static final int MAX_BYTES = 72;

    /** よく使われるパスワードの一覧（小文字・1行に1つ）。出どころとライセンスは common-passwords.LICENSE.txt（docs/adr/0004-common-password-blocklist.md） */
    private static final String BLOCKLIST_FILE = "/common-passwords.txt.gz";
    /** 読めた語がこれより少なければ、一覧が壊れたか取り違えたとみなして起動を止める（今の一覧で8文字以上は約8千語。MIN_LENGTH を上げると下回って起動が止まる＝ADR 0004） */
    private static final int MIN_BLOCKLIST_SIZE = 5_000;

    private final Set<String> blocklist;

    public PasswordValidationService() {
        this.blocklist = loadBlocklist(PasswordValidationService.class.getResourceAsStream(BLOCKLIST_FILE));
    }

    /** 一覧を読む。無い・読めない・少なすぎるなら例外（黙って照合なしで動かさない）。長さの決まりで先に断るものは持たない。 */
    static Set<String> loadBlocklist(InputStream gzip) {
        if (gzip == null) {
            throw new IllegalStateException(BLOCKLIST_FILE + " is missing");
        }
        Set<String> words;
        try (BufferedReader lines = new BufferedReader(new InputStreamReader(new GZIPInputStream(gzip), StandardCharsets.UTF_8))) {
            words = lines.lines().filter(w -> w.length() >= MIN_LENGTH).collect(Collectors.toUnmodifiableSet());
        } catch (IOException | UncheckedIOException e) {
            throw new IllegalStateException(BLOCKLIST_FILE + " cannot be read", e);
        }
        if (words.size() < MIN_BLOCKLIST_SIZE) {
            throw new IllegalStateException(BLOCKLIST_FILE + " has only " + words.size() + " usable entries");
        }
        return words;
    }

    public ValidationResult validate(String password, String confirmPassword, String username) {
        if (password == null || password.isEmpty()) {
            return new ValidationResult(false, "Password is required.");
        }

        if (!password.equals(confirmPassword)) {
            return new ValidationResult(false, "Passwords do not match.");
        }

        if (password.length() < MIN_LENGTH) {
            return new ValidationResult(false, "Password must be at least " + MIN_LENGTH + " characters long.");
        }

        if (password.length() > MAX_LENGTH) {
            return new ValidationResult(false, "Password is too long.");
        }

        if (password.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            return new ValidationResult(false, "Password is too long.");
        }

        // NIST: No composition rules (e.g. "must contain special chars") enforced.
        // The entire password is compared with the blocklist, not substrings (SP 800-63B-4 3.1.1.2). Case is ignored.

        if (blocklist.contains(password.toLowerCase(Locale.ROOT))) {
            return new ValidationResult(false, "This password is too common and cannot be used.");
        }

        if (username != null && password.toLowerCase(Locale.ROOT).contains(username.toLowerCase(Locale.ROOT))) {
             return new ValidationResult(false, "Password cannot contain your username.");
        }

        return new ValidationResult(true, null);
    }

    public record ValidationResult(boolean isValid, String errorMessage) {}
}
