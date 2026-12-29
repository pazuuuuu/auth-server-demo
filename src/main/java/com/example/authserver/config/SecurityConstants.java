package com.example.authserver.config;

import java.util.List;

public final class SecurityConstants {

    private SecurityConstants() {
        // Private constructor to prevent instantiation
    }

    public static final String LOGIN_URL = "/login";
    public static final String LOGIN_PROCESSING_URL = "/login";
    public static final String LOGOUT_URL = "/logout";
    public static final String ERROR_URL = "/error";

    // WebAuthn
    public static final String WEBAUTHN_PREFIX = "/webauthn/**";
    public static final String LOGIN_WEBAUTHN_PREFIX = "/login/webauthn/**";

    // Password Reset
    public static final String FORGOT_PASSWORD_PREFIX = "/forgot-password/**";
    public static final String RESET_PASSWORD_PREFIX = "/reset-password/**";

    // 誰でも登録できる画面（docs/deploy.md §10）
    public static final String SIGNUP_URL = "/signup";

    // Static Resources
    public static final String CSS_Resources = "/css/**";
    public static final String IMAGES_Resources = "/images/**";

    public static final String RP_NAME = "Auth Server";

    // ACR Values
    public static final String ACR_PASSWORD = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password";
    public static final String ACR_PASSKEY = "urn:oasis:names:tc:SAML:2.0:ac:classes:PublicKey";

    // AMR Values（RFC 8176 §2。docs/harness.md §7.11 Q2）。pwd＝パスワード。パスキーは pop（鍵を持っていることの証明）＋user（利用者がいることの確認＝WebAuthn の UP。UV ではない）。
    // hwk／swk（鍵が端末に閉じているか）は同期パスキーで決められないので使わない
    public static final List<String> AMR_PASSWORD = List.of("pwd");
    public static final List<String> AMR_PASSKEY = List.of("pop", "user");
}
