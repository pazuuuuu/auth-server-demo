package com.example.authserver.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Clock;

/**
 * パスキーの登録のオプションを出す前に、直近（RecentAuthentication.WINDOW）に本人確認をしたかを確かめる（docs/harness.md §7.13・Q1）。
 * 直近でなければ 403 と {@code reauthentication_required} を返し、画面は /reauthenticate へ送る。
 * 確かめるのはオプションの窓口だけ：登録の本体はオプションで出した challenge（期限5分・1回限り）が無ければ通らない。
 */
public class ReauthenticationRequiredFilter extends OncePerRequestFilter {

    public static final String ERROR = "reauthentication_required";

    private static final RequestMatcher REGISTER_OPTIONS =
            new AntPathRequestMatcher("/webauthn/register/options", HttpMethod.POST.name());

    private final Clock clock;

    public ReauthenticationRequiredFilter(Clock clock) {
        this.clock = clock;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (REGISTER_OPTIONS.matches(request) && !RecentAuthentication.isRecent(request.getSession(false), clock)) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"error\":\"" + ERROR + "\",\"reauthenticate\":\"/reauthenticate\"}");
            return;
        }
        chain.doFilter(request, response);
    }
}
