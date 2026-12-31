package com.example.authserver.service;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.zip.GZIPOutputStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** パスワードの決まり（登録と再設定で共通）。 */
class PasswordValidationServiceTest {

    private final PasswordValidationService service = new PasswordValidationService();

    private PasswordValidationService.ValidationResult check(String password) {
        return service.validate(password, password, "someone");
    }

    @Test
    void BCryptが扱えるUTF8で72バイトまでを通し_それを超えたら断る() {
        assertThat(check("あ".repeat(24)).isValid()).as("72 バイト").isTrue();
        assertThat(check("あ".repeat(25)).isValid()).as("75 バイト＝encode が例外を投げる長さ").isFalse();
        assertThat(check("あ".repeat(25)).errorMessage()).isEqualTo("Password is too long.");
        assertThat(check("😀".repeat(19)).isValid()).as("76 バイト").isFalse();
        assertThat(check("a".repeat(64)).isValid()).as("ASCII の 64 文字＝64 バイト").isTrue();
        assertThat(check("a".repeat(65)).isValid()).as("文字数の上限").isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"password", "12345678", "pass1234", "password1", "qwerty123", "iloveyou", "p@ssw0rd", "PassWord1", "QWERTY123"})
    void よく使われるパスワードは_大文字小文字を問わず理由つきで断る(String common) {
        assertThat(check(common).isValid()).isFalse();
        assertThat(check(common).errorMessage()).isEqualTo("This password is too common and cannot be used.");
    }

    @Test
    void 一覧の語を含むだけなら断らない() {
        // 照合はパスワード全体で行う（NIST SP 800-63B-4 §3.1.1.2。部分の一致では断らない）
        assertThat(check("password-of-a-quiet-harbor").isValid()).isTrue();
        assertThat(check("Mountain-Lantern-42").isValid()).isTrue();
        // 1文字足しただけでも、一覧に無ければ通る（docs/adr/0004-common-password-blocklist.md の「残る限界」の例）
        assertThat(check("qwerty123!").isValid()).isTrue();
    }

    @Test
    void 照合は動かす環境の言語に左右されない() {
        Locale before = Locale.getDefault();
        try {
            // トルコ語では I の小文字が ı になる。既定の言語で小文字にすると "ILOVEYOU" が一覧に当たらない
            Locale.setDefault(Locale.forLanguageTag("tr"));
            assertThat(check("ILOVEYOU").isValid()).isFalse();
            assertThat(service.validate("MY-ALICE-PW", "MY-ALICE-PW", "alice").errorMessage())
                    .isEqualTo("Password cannot contain your username.");
        } finally {
            Locale.setDefault(before);
        }
    }

    @Test
    void 一覧が無い_壊れている_少なすぎるなら起動を止める() throws IOException {
        assertThatThrownBy(() -> PasswordValidationService.loadBlocklist(null))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("is missing");
        assertThatThrownBy(() -> PasswordValidationService.loadBlocklist(new ByteArrayInputStream("password\n".getBytes(StandardCharsets.UTF_8))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("cannot be read");
        InputStream few = gzip("password\nqwerty123\n");
        assertThatThrownBy(() -> PasswordValidationService.loadBlocklist(few))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("only 2 usable entries");
        // 途中で切れたファイル
        byte[] whole;
        try (InputStream in = PasswordValidationService.class.getResourceAsStream("/common-passwords.txt.gz")) {
            whole = in.readAllBytes();
        }
        assertThatThrownBy(() -> PasswordValidationService.loadBlocklist(new ByteArrayInputStream(whole, 0, whole.length - 100)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("cannot be read");
    }

    private static InputStream gzip(String text) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(text.getBytes(StandardCharsets.UTF_8));
        }
        return new ByteArrayInputStream(out.toByteArray());
    }
}
