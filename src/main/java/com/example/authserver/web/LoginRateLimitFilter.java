package com.example.authserver.web;

import java.io.IOException;

import com.example.authserver.config.SecurityConstants;
import com.example.authserver.service.LoginAttemptLimiter;
import com.example.authserver.service.SignupRateLimiter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * パスワードのログイン（POST /login）の前で、失敗の回数の上限に達していれば、パスワードを確かめずに
 * {@code /login?locked} へ戻す（docs/deploy.md §11）。通した要求は、終わった後に成功か失敗かを数える。
 * CSRF の確認の後・ログインのフィルタの前に置く（CSRF で落ちた送信は数えない）。
 * 送り元は Tomcat が決めたもの（{@code getRemoteAddr()}。登録の画面と同じ＝docs/deploy.md §10.2）。ヘッダーを自分では読まない。
 */
public class LoginRateLimitFilter extends OncePerRequestFilter {

    static final String LOCKED_URL = SecurityConstants.LOGIN_URL + "?locked";

    private final LoginAttemptLimiter limiter;

    public LoginRateLimitFilter(LoginAttemptLimiter limiter) {
        this.limiter = limiter;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !("POST".equals(request.getMethod())
                && SecurityConstants.LOGIN_URL.equals(request.getRequestURI().substring(request.getContextPath().length())));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String username = request.getParameter("username");
        String client = SignupRateLimiter.clientKey(request.getRemoteAddr());
        if (limiter.isBlocked(username, client)) {
            response.sendRedirect(request.getContextPath() + LOCKED_URL);
            return;
        }
        chain.doFilter(request, response);
        // ログインのフィルタは、成功なら認証を入れ、失敗なら空にしてから戻る（例外のときは数えない）
        Authentication result = SecurityContextHolder.getContext().getAuthentication();
        if (result instanceof UsernamePasswordAuthenticationToken && result.isAuthenticated()) {
            limiter.recordSuccess(username, client);
        } else {
            limiter.recordFailure(username, client);
        }
    }
}
