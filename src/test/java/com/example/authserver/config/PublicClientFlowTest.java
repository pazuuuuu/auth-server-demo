package com.example.authserver.config;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * ブラウザだけで動くテスト用 RP の公開クライアント（spa-client。docs/test-rp.md §5）の振る舞い。
 * 公開クライアントは秘密を持てないので、認可コードを守るのは PKCE だけ（RFC 9700 §2.1.1）。
 */
@SpringBootTest
@AutoConfigureMockMvc
class PublicClientFlowTest {

    private static final String CLIENT_ID = "spa-client";
    private static final String ORIGIN = "http://127.0.0.1:9100";
    private static final String REDIRECT = ORIGIN + "/callback";
    private static final String VERIFIER = "spa-verifier-0123456789-0123456789-0123456789";

    @Autowired
    MockMvc mvc;

    @Autowired
    ObjectMapper json;

    @Autowired
    RegisteredClientRepository clients;

    @Test
    void 公開クライアントはPKCEが無ければ認可コードを出さない() throws Exception {
        MultiValueMap<String, String> params = redirectParams(mvc.perform(authorize()).andReturn());

        assertThat(params.getFirst("error")).isEqualTo("invalid_request");
        assertThat(params).doesNotContainKey("code");
    }

    @Test
    void 公開クライアントは秘密なしにcode_verifierで交換できリフレッシュトークンは出さない() throws Exception {
        MvcResult result = mvc.perform(tokenRequest(code(), VERIFIER).header("Origin", ORIGIN)).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        JsonNode tokens = body(result);
        assertThat(tokens.path("access_token").asText()).isNotEmpty();
        assertThat(SignedJWT.parse(tokens.path("id_token").asText()).getJWTClaimsSet().getAudience()).containsExactly(CLIENT_ID);
        // 公開クライアントにはリフレッシュトークンを出さない（漏れたら誰でも使える。docs/test-rp.md §5）
        assertThat(tokens.has("refresh_token")).isFalse();
        // ブラウザから呼べるよう、SPA の origin には応答を読ませる（BrowserClientCorsTest）
        assertThat(result.getResponse().getHeader("Access-Control-Allow-Origin")).isEqualTo(ORIGIN);
    }

    @Test
    void 公開クライアントにはグラントにrefresh_tokenを書いてもリフレッシュトークンを出さない() throws Exception {
        // 登録を書き間違えても出ない（守りはトークンを作る側＝CustomRefreshTokenGenerator。spa-client の登録は OidcClientRegistrationTest）
        String clientId = "public-with-refresh-grant-" + UUID.randomUUID();
        clients.save(RegisteredClient.from(clients.findByClientId(CLIENT_ID))
                .id(UUID.randomUUID().toString()).clientId(clientId)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .build());

        String code = redirectParams(mvc.perform(get("/oauth2/authorize").with(user("spa-user"))
                .queryParam("response_type", "code").queryParam("client_id", clientId).queryParam("scope", "openid")
                .queryParam("redirect_uri", REDIRECT).queryParam("state", "s")
                .queryParam("code_challenge", challenge(VERIFIER)).queryParam("code_challenge_method", "S256")).andReturn())
                .getFirst("code");
        MvcResult result = mvc.perform(post("/oauth2/token")
                .param("grant_type", "authorization_code").param("code", code).param("redirect_uri", REDIRECT)
                .param("client_id", clientId).param("code_verifier", VERIFIER)).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(result).path("access_token").asText()).isNotEmpty();
        assertThat(body(result).has("refresh_token")).isFalse();
    }

    @Test
    void 公開クライアントはcode_verifierが無いか違えば交換しない() throws Exception {
        MvcResult missing = mvc.perform(tokenRequest(code(), null)).andReturn();
        // code_verifier が無いと公開クライアントとしての認証ができない（秘密も無いので、誰なのか分からない）
        assertThat(missing.getResponse().getStatus()).isEqualTo(401);
        assertThat(missing.getResponse().getContentAsString(StandardCharsets.UTF_8)).doesNotContain("access_token");

        MvcResult wrong = mvc.perform(tokenRequest(code(), VERIFIER + "x")).andReturn();
        assertThat(wrong.getResponse().getStatus()).isEqualTo(400);
        assertThat(body(wrong).path("error").asText()).isEqualTo("invalid_grant");
        assertThat(body(wrong).has("access_token")).isFalse();
    }

    // --- 補助 ---

    /** scope が openid だけなので同意を省いてコードを返す（同意そのものは RfcConformanceTest）。 */
    private static MockHttpServletRequestBuilder authorize() {
        return get("/oauth2/authorize").with(user("spa-user"))
                .queryParam("response_type", "code").queryParam("client_id", CLIENT_ID).queryParam("scope", "openid")
                .queryParam("redirect_uri", REDIRECT).queryParam("state", "s");
    }

    private String code() throws Exception {
        MultiValueMap<String, String> params = redirectParams(mvc.perform(authorize()
                .queryParam("code_challenge", challenge(VERIFIER)).queryParam("code_challenge_method", "S256")).andReturn());
        assertThat(params.getFirst("code")).as("認可コード（%s）", params).isNotEmpty();
        return params.getFirst("code");
    }

    /** 公開クライアントのトークン要求：Basic 認証も client_secret も無く、client_id を本文で送る。 */
    private static MockHttpServletRequestBuilder tokenRequest(String code, String verifier) {
        MockHttpServletRequestBuilder request = post("/oauth2/token")
                .param("grant_type", "authorization_code").param("code", code).param("redirect_uri", REDIRECT)
                .param("client_id", CLIENT_ID);
        return verifier == null ? request : request.param("code_verifier", verifier);
    }

    private static MultiValueMap<String, String> redirectParams(MvcResult result) {
        String location = result.getResponse().getHeader("Location");
        assertThat(location).as("status=%s error=%s", result.getResponse().getStatus(), result.getResponse().getErrorMessage())
                .startsWith(REDIRECT + "?");
        return UriComponentsBuilder.fromUriString(location).build().getQueryParams();
    }

    private JsonNode body(MvcResult result) throws Exception {
        return json.readTree(result.getResponse().getContentAsString(StandardCharsets.UTF_8));
    }

    private static String challenge(String verifier) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }
}
