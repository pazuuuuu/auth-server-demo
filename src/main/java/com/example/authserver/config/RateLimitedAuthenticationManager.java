package com.example.authserver.config;

import com.example.authserver.service.LoginAttemptLimiter;

import static com.example.authserver.service.LoginAttemptLimiter.Kind.LOGIN;
import com.example.authserver.service.LoginLockedException;
import com.example.authserver.service.SignupRateLimiter;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.WebAuthenticationDetails;

/**
 * パスワードのログインの失敗の回数の制限（docs/deploy.md §11）。ログインのフィルタが呼ぶ認証マネージャーを包む：
 * ログインのフィルタが受けた要求だけを、フィルタが整えた利用者名（前後の空白を落とした後）で数える
 * （前の形のフィルタは、利用者名の空白の変種・パスの書き方で数えを逃れられた＝reviewer の指摘 R1・R2）。
 * 送り元は、フィルタが要求から作った {@link WebAuthenticationDetails#getRemoteAddress()}＝Tomcat が決めたもの（docs/deploy.md §10.2）。
 */
final class RateLimitedAuthenticationManager implements AuthenticationManager {

    private final AuthenticationManager delegate;
    private final LoginAttemptLimiter limiter;

    RateLimitedAuthenticationManager(AuthenticationManager delegate, LoginAttemptLimiter limiter) {
        this.delegate = delegate;
        this.limiter = limiter;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        String username = authentication.getName();
        String client = SignupRateLimiter.clientKey(remoteAddress(authentication));
        if (!limiter.tryBegin(LOGIN, username, client)) {
            throw new LoginLockedException();
        }
        try {
            Authentication result = delegate.authenticate(authentication);
            limiter.succeeded(LOGIN, username, client);
            return result;
        } catch (AuthenticationServiceException ex) {
            // 確かめられなかった（DB が落ちているなど）。利用者の失敗としては数えない
            limiter.abandoned(LOGIN, username, client);
            throw ex;
        } catch (AuthenticationException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            limiter.abandoned(LOGIN, username, client);
            throw ex;
        }
    }

    private static String remoteAddress(Authentication authentication) {
        return authentication.getDetails() instanceof WebAuthenticationDetails details ? details.getRemoteAddress() : null;
    }
}
