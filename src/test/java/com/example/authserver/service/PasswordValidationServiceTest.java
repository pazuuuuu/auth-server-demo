package com.example.authserver.service;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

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
}
