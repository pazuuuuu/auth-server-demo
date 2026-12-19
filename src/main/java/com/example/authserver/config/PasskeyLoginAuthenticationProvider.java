package com.example.authserver.config;

import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UserDetailsChecker;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationProvider;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;

/**
 * パスキーのログイン。パスキーの検証（{@link WebAuthnAuthenticationProvider}）の後に、利用者の状態（無効・ロック・期限切れ）を
 * 確かめる。パスワードのログイン（DaoAuthenticationProvider）と同じく、無効にした利用者はログインさせない（docs/harness.md §7.15）。
 * 状態を見るのは検証の後なので、応答は検証に失敗したときと同じ 401（無効かどうかを、正しいパスキーを持たない人に見せない）。
 */
public class PasskeyLoginAuthenticationProvider implements AuthenticationProvider {

    private final AuthenticationProvider verification;
    private final UserDetailsService users;
    private final UserDetailsChecker status = new AccountStatusUserDetailsChecker();

    public PasskeyLoginAuthenticationProvider(WebAuthnRelyingPartyOperations relyingPartyOperations, UserDetailsService users) {
        this.verification = new WebAuthnAuthenticationProvider(relyingPartyOperations, users);
        this.users = users;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        Authentication verified = verification.authenticate(authentication);
        if (verified != null) {
            status.check(users.loadUserByUsername(verified.getName()));
        }
        return verified;
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return verification.supports(authentication);
    }
}
