package com.example.authserver.web;

import com.example.authserver.config.PasskeyRegistrationRejectedException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * パスキーの登録（POST /webauthn/register）で検証に落ちた応答を、500 ではなく 400 で返す（docs/harness.md §7.18）。
 * Spring Security 6.5 の登録のフィルタは検証の例外を捕まえずに投げるため、そのままだとサーバの故障（5xx）に見える。
 * 変えるのは {@link PasskeyRegistrationRejectedException} だけ。本文は Spring の成功の応答と同じ形で、どの検査で落ちたかは返さない。
 */
public class PasskeyRegistrationRejectedFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(PasskeyRegistrationRejectedFilter.class);

    private static final RequestMatcher REGISTER =
            new AntPathRequestMatcher("/webauthn/register", HttpMethod.POST.name());

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !REGISTER.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        try {
            chain.doFilter(request, response);
        } catch (PasskeyRegistrationRejectedException ex) {
            log.info("Rejected passkey registration: {}", ex.getMessage());
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"success\":false}");
        }
    }
}
