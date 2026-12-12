package com.example.authserver.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;

/**
 * CORS を許すのは、登録した SPA の origin から、SPA が呼ぶ窓口（ディスカバリ・トークン・userinfo）へだけ（BrowserClientCors・docs/test-rp.md §5）。
 * 守りの分岐は「許さないこと」を assert する。トークンの応答そのものに付くことは PublicClientFlowTest。
 */
@SpringBootTest
@AutoConfigureMockMvc
class BrowserClientCorsTest {

    private static final String SPA = "http://127.0.0.1:9100";

    @Autowired
    MockMvc mvc;

    @Test
    void SPAのoriginからディスカバリとトークンとuserinfoを呼べる() throws Exception {
        MvcResult token = mvc.perform(preflight("/oauth2/token", SPA, "POST", "content-type")).andReturn();
        assertAllowed(token, "/oauth2/token");

        MvcResult userinfo = mvc.perform(preflight("/userinfo", SPA, "GET", "authorization")).andReturn();
        assertAllowed(userinfo, "/userinfo");

        MvcResult discovery = mvc.perform(get("/.well-known/openid-configuration").header("Origin", SPA)).andReturn();
        assertThat(discovery.getResponse().getStatus()).isEqualTo(200);
        assertAllowed(discovery, "discovery");
    }

    @Test
    void 登録していないoriginには許さない() throws Exception {
        // ポート・ホストの書き方・スキームが違うだけでも別の origin（完全一致）
        for (String origin : new String[] {"https://evil.example", "http://127.0.0.1:9101", "http://localhost:9100",
                "https://127.0.0.1:9100", "null"}) {
            MvcResult preflight = mvc.perform(preflight("/oauth2/token", origin, "POST", "content-type")).andReturn();
            assertThat(preflight.getResponse().getStatus()).as(origin).isEqualTo(403);
            assertThat(preflight.getResponse().getHeader("Access-Control-Allow-Origin")).as(origin).isNull();

            MvcResult discovery = mvc.perform(get("/.well-known/openid-configuration").header("Origin", origin)).andReturn();
            assertThat(discovery.getResponse().getHeader("Access-Control-Allow-Origin")).as(origin).isNull();
        }
    }

    @Test
    void SPAが呼ばない窓口とログインや同意の画面には許さない() throws Exception {
        for (String path : new String[] {"/oauth2/jwks", "/oauth2/introspect", "/oauth2/revoke", "/oauth2/authorize",
                "/connect/logout", "/login", "/"}) {
            MvcResult preflight = mvc.perform(preflight(path, SPA, "POST", "content-type")).andReturn();
            assertThat(preflight.getResponse().getHeader("Access-Control-Allow-Origin")).as(path).isNull();

            MvcResult actual = mvc.perform(get(path).header("Origin", SPA)).andReturn();
            assertThat(actual.getResponse().getHeader("Access-Control-Allow-Origin")).as(path).isNull();
        }
    }

    @Test
    void Cookieつきの呼び出しは許さない() throws Exception {
        // 許すと、利用者が SPA を開いている間、ログインの Cookie つきで窓口を呼べてしまう（トークンも userinfo も Cookie は要らない）
        MvcResult result = mvc.perform(preflight("/userinfo", SPA, "GET", "authorization")).andReturn();

        assertThat(result.getResponse().getHeader("Access-Control-Allow-Credentials")).isNull();
    }

    // --- 補助 ---

    private static MockHttpServletRequestBuilder preflight(String path, String origin, String method, String headers) {
        return options(path).header("Origin", origin)
                .header("Access-Control-Request-Method", method)
                .header("Access-Control-Request-Headers", headers);
    }

    private static void assertAllowed(MvcResult result, String what) {
        assertThat(result.getResponse().getStatus()).as(what).isEqualTo(200);
        assertThat(result.getResponse().getHeader("Access-Control-Allow-Origin")).as(what).isEqualTo(SPA);
    }
}
