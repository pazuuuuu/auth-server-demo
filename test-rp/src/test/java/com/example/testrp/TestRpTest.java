package com.example.testrp;

import java.net.URI;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.util.MultiValueMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Client;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * テスト用 RP（docs/test-rp.md）。認可サーバは動かさず、クライアントの登録をテストの中で作る
 * （本物の設定は起動のときに認可サーバのディスカバリを読むため）。認可サーバと通しで動くかは docs/test-rp.md の手順で確かめる。
 */
@SpringBootTest(properties = "OIDC_CLIENT_SECRET=test-only-secret")
@AutoConfigureMockMvc
class TestRpTest {

    static final String AS = "http://localhost:8080";

    @TestConfiguration
    static class Clients {
        @Bean
        ClientRegistrationRepository clientRegistrationRepository() {
            return new InMemoryClientRegistrationRepository(registration());
        }
    }

    static ClientRegistration registration() {
        return ClientRegistration.withRegistrationId("oidc-client")
                .clientId("oidc-client").clientSecret("test-only-secret")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .scope("openid", "profile")
                .issuerUri(AS)
                .authorizationUri(AS + "/oauth2/authorize").tokenUri(AS + "/oauth2/token")
                .jwkSetUri(AS + "/oauth2/jwks").userInfoUri(AS + "/userinfo").userNameAttributeName("sub")
                .providerConfigurationMetadata(Map.of("end_session_endpoint", AS + "/connect/logout"))
                .build();
    }

    @Autowired
    MockMvc mvc;

    @Test
    void 認可要求はPKCEのS256とnonceとstateを付けて認可サーバへ送る() throws Exception {
        URI location = URI.create(mvc.perform(get("/oauth2/authorization/oidc-client"))
                .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl());
        MultiValueMap<String, String> q = UriComponentsBuilder.fromUri(location).build().getQueryParams();

        assertThat(location.toString()).startsWith(AS + "/oauth2/authorize?");
        assertThat(q.getFirst("response_type")).isEqualTo("code");
        assertThat(q.getFirst("client_id")).isEqualTo("oidc-client");
        assertThat(q.getFirst("code_challenge_method")).isEqualTo("S256");
        assertThat(q.getFirst("code_challenge")).isNotBlank();
        assertThat(q.getFirst("nonce")).isNotBlank();
        assertThat(q.getFirst("state")).isNotBlank();
        assertThat(q.getFirst("scope")).contains("openid");
    }

    @Test
    void ログインしていなければログインの入口だけを見せる() throws Exception {
        String html = mvc.perform(get("/")).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(html).contains("/oauth2/authorization/oidc-client").doesNotContain("id=\"id-token\"");
    }

    @Test
    void ほかの画面はログインを求める() throws Exception {
        mvc.perform(get("/anything")).andExpect(status().is3xxRedirection());
    }

    @Test
    void ログインしていればIDトークンのclaimを見せトークンの値は出さない() throws Exception {
        Instant now = Instant.now();
        OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
                "access-token-value-must-not-be-shown", now, now.plusSeconds(300), Set.of("openid", "profile"));
        String html = mvc.perform(get("/me").with(oidcLogin().clientRegistration(registration())
                        .idToken(t -> t.tokenValue("id-token-value-must-not-be-shown").claim("acr", "urn:test")))
                        // oidcLogin() はアクセストークンを差し替えられないので、同じクライアントの認可を oauth2Client() で上書きする
                        .with(oauth2Client().clientRegistration(registration()).accessToken(accessToken)))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();

        assertThat(html).contains("id=\"id-token\"", "urn:test", "profile")
                .doesNotContain("id-token-value-must-not-be-shown", "access-token-value-must-not-be-shown");
    }

    @Test
    void ログインしていればトップから結果の画面へ送る() throws Exception {
        mvc.perform(get("/").with(oidcLogin().clientRegistration(registration())))
                .andExpect(status().is3xxRedirection())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl("/me"));
    }

    @Test
    void CSRFトークンの無いログアウトはログアウトさせず認可サーバへも送らない() throws Exception {
        mvc.perform(post("/logout").with(oidcLogin().clientRegistration(registration())))
                .andExpect(status().isForbidden());
    }

    @Test
    void ログアウトは認可サーバのログアウトへ送りこのRPへ戻す() throws Exception {
        String location = mvc.perform(post("/logout").with(csrf()).with(oidcLogin().clientRegistration(registration())))
                .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        MultiValueMap<String, String> q = UriComponentsBuilder.fromUriString(location).build().getQueryParams();

        assertThat(location).startsWith(AS + "/connect/logout?");
        assertThat(q.getFirst("id_token_hint")).isNotBlank();
        assertThat(q.getFirst("post_logout_redirect_uri")).isEqualTo("http://localhost/");
    }
}
