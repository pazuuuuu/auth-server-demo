package com.example.authserver.web;

import com.example.authserver.config.PasskeyRegistrationRejectedException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * 400 に変えるのは「登録の窓口」で「検証で落とした」ときだけ（docs/harness.md §7.18）。
 * 広げると、サーバの故障まで利用者の誤り（4xx）に見え、SLO の 5xx に数えられなくなる。
 */
class PasskeyRegistrationRejectedFilterTest {

    private final PasskeyRegistrationRejectedFilter filter = new PasskeyRegistrationRejectedFilter();

    @Test
    void 登録の窓口で検証に落ちたら400と成否だけを返す() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request("POST", "/webauthn/register"), response,
                throwing(new PasskeyRegistrationRejectedException("bad origin", null)));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getContentAsString()).isEqualTo("{\"success\":false}");
    }

    @Test
    void 登録の窓口でもほかの例外は変えずにそのまま投げる() {
        IllegalStateException failure = new IllegalStateException("database is down");

        assertThatThrownBy(() -> filter.doFilter(request("POST", "/webauthn/register"),
                new MockHttpServletResponse(), throwing(failure))).isSameAs(failure);
    }

    @Test
    void 登録の窓口でなければ検証の例外も変えない() {
        PasskeyRegistrationRejectedException rejected = new PasskeyRegistrationRejectedException("bad origin", null);

        assertThatThrownBy(() -> filter.doFilter(request("POST", "/login/webauthn"),
                new MockHttpServletResponse(), throwing(rejected))).isSameAs(rejected);
        assertThatThrownBy(() -> filter.doFilter(request("GET", "/webauthn/register"),
                new MockHttpServletResponse(), throwing(rejected))).isSameAs(rejected);
    }

    private static MockHttpServletRequest request(String method, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        return request;
    }

    private static MockFilterChain throwing(RuntimeException ex) {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) {
                throw ex;
            }
        });
    }
}
