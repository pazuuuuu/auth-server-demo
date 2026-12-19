package com.example.authserver.config;

import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.web.filter.OncePerRequestFilter;

/**
 * DPoP（RFC 9449）は使わない（docs/harness.md §7.5 の判断3・§7.16）。認可サーバの窓口に届いた DPoP の証明を、
 * 認可サーバに渡す前に取り除く：{@code DPoP} ヘッダーと、同じ値を表す引数（{@code dpop_proof}・{@code dpop_method}・{@code dpop_target_uri}）。
 * 取り除いた要求は DPoP の無い要求として扱われ、トークンは今までどおり Bearer で出る（RFC 9449 §5：クライアントは
 * {@code token_type} で分かる）。{@code Authorization: DPoP …}（DPoP の方式）は資格情報の無い要求として扱い、
 * userinfo などは Bearer の 401 で答える（DPoP を求める応答をしない）。
 */
public class IgnoreDPoPFilter extends OncePerRequestFilter {

    static final String HEADER = "DPoP";
    static final Set<String> PARAMETERS = Set.of("dpop_proof", "dpop_method", "dpop_target_uri");
    private static final String AUTHORIZATION = "Authorization";

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getHeader(HEADER) == null && !dPoPScheme(request.getHeader(AUTHORIZATION))
                && PARAMETERS.stream().noneMatch((p) -> request.getParameter(p) != null)) {
            chain.doFilter(request, response);
            return;
        }
        chain.doFilter(new WithoutDPoP(request), response);
    }

    static boolean dPoPScheme(String authorization) {
        return authorization != null && authorization.regionMatches(true, 0, "DPoP ", 0, 5);
    }

    private static final class WithoutDPoP extends HttpServletRequestWrapper {

        WithoutDPoP(HttpServletRequest request) {
            super(request);
        }

        /** 取り除くヘッダーか：DPoP の証明と、DPoP の方式の Authorization。 */
        private boolean hidden(String name) {
            return HEADER.equalsIgnoreCase(name)
                    || (AUTHORIZATION.equalsIgnoreCase(name) && dPoPScheme(super.getHeader(AUTHORIZATION)));
        }

        @Override
        public String getHeader(String name) {
            return hidden(name) ? null : super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            return hidden(name) ? Collections.emptyEnumeration() : super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            return Collections.enumeration(Collections.list(super.getHeaderNames()).stream()
                .filter((n) -> !hidden(n)).toList());
        }

        @Override
        public String getParameter(String name) {
            return PARAMETERS.contains(name) ? null : super.getParameter(name);
        }

        @Override
        public String[] getParameterValues(String name) {
            return PARAMETERS.contains(name) ? null : super.getParameterValues(name);
        }

        @Override
        public Map<String, String[]> getParameterMap() {
            Map<String, String[]> map = new LinkedHashMap<>(super.getParameterMap());
            map.keySet().removeAll(PARAMETERS);
            return Collections.unmodifiableMap(map);
        }

        @Override
        public Enumeration<String> getParameterNames() {
            return Collections.enumeration(getParameterMap().keySet());
        }
    }
}
