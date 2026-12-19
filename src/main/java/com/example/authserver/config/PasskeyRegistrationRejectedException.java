package com.example.authserver.config;

/**
 * パスキーの登録の応答を検証で落としたこと（利用者の誤りか攻撃の試み。サーバの故障ではない）を表す（docs/harness.md §7.18）。
 * {@link com.example.authserver.web.PasskeyRegistrationRejectedFilter} がこの型だけを 400 に変える。ほかの例外は今までどおり 500 のまま。
 */
public final class PasskeyRegistrationRejectedException extends RuntimeException {

    public PasskeyRegistrationRejectedException(String message, Throwable cause) {
        super(message, cause);
    }
}
