package com.example.authserver.config;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * RFC・OpenID Connect の要件のうち、AuthorizationCodeFlowTest（守りの分岐）で見ていないものを、エンドポイントへの要求で確かめる。
 * 要件とテストの対応は docs/rfc-conformance.md（表に載せたテストが消えたら RfcConformanceRulesTest が落ちる）。
 */
@SpringBootTest
@AutoConfigureMockMvc
class RfcConformanceTest {

    private static final String CLIENT_ID = "oidc-client";
    private static final String SECRET = "test-only-client-secret-0123456789abcdef";
    private static final String REDIRECT = "https://oidcdebugger.com/debug";
    private static final String VERIFIER = "verifier-0123456789-0123456789-0123456789-abcdef";

    @Autowired
    MockMvc mvc;

    @Autowired
    ObjectMapper json;

    @Autowired
    JWKSource<SecurityContext> jwkSource;

    @Autowired
    RegisteredClientRepository clients;

    @Autowired
    PasswordEncoder passwordEncoder;

    @Autowired
    OAuth2AuthorizationService authorizations;

    // --- メタデータ（OpenID Connect Discovery 1.0・RFC 8414） ---

    @Test
    void ディスカバリの発行者と各エンドポイントは同じ発行者の下にありcodeとS256だけを示す() throws Exception {
        for (String path : List.of("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")) {
            JsonNode meta = body(mvc.perform(get(path)).andReturn());
            String issuer = meta.path("issuer").asText();

            // 取りに行った URL（MockMvc の既定は http://localhost）と issuer が一致する（Discovery §4.3・RFC 8414 §3.3）
            assertThat(issuer).as(path).isEqualTo("http://localhost");
            for (String endpoint : List.of("authorization_endpoint", "token_endpoint", "jwks_uri")) {
                assertThat(meta.path(endpoint).asText()).as("%s %s", path, endpoint).startsWith(issuer + "/");
            }
            assertThat(texts(meta.path("response_types_supported"))).as(path).containsExactly("code");
            assertThat(texts(meta.path("code_challenge_methods_supported"))).as(path).containsExactly("S256");
            assertThat(texts(meta.path("grant_types_supported"))).as(path).contains("authorization_code").doesNotContain("password", "implicit");
        }
        JsonNode oidc = body(mvc.perform(get("/.well-known/openid-configuration")).andReturn());
        assertThat(texts(oidc.path("id_token_signing_alg_values_supported"))).contains("RS256").doesNotContain("none");
        assertThat(texts(oidc.path("subject_types_supported"))).isNotEmpty();
    }

    // --- トークン応答（RFC 6749 §5.1・§5.2） ---

    @Test
    void トークン応答はキャッシュさせずBearerで返す() throws Exception {
        MvcResult result = mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(result.getResponse().getHeader("Cache-Control")).contains("no-store");
        assertThat(result.getResponse().getHeader("Pragma")).isEqualTo("no-cache");
        assertThat(body(result).path("token_type").asText()).isEqualToIgnoringCase("Bearer");
        assertThat(body(result).path("expires_in").asLong()).isPositive();
    }

    @Test
    void トークンエンドポイントのエラーはJSONのerrorで返しトークンを出さない() throws Exception {
        MvcResult result = mvc.perform(tokenRequest("not-a-code").with(httpBasic(CLIENT_ID, SECRET))).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        assertThat(result.getResponse().getContentType()).startsWith("application/json");
        assertThat(body(result).path("error").asText()).isEqualTo("invalid_grant");
        assertThat(body(result).has("access_token")).isFalse();
    }

    // --- ID トークン（OpenID Connect Core 1.0 §2・§3.1.3.7） ---

    @Test
    void IDトークンは署名を検証でき発行者と宛先と期限と認可要求のnonceを持つ() throws Exception {
        String issuer = body(mvc.perform(get("/.well-known/openid-configuration")).andReturn()).path("issuer").asText();
        JsonNode tokens = body(mvc.perform(tokenRequest(code("n-0123456789")).with(httpBasic(CLIENT_ID, SECRET))).andReturn());

        Jwt idToken = decoder().decode(tokens.path("id_token").asText());

        assertThat(idToken.getHeaders().get("alg")).isEqualTo("RS256");
        assertThat(idToken.getIssuer().toString()).isEqualTo(issuer);
        assertThat(idToken.getAudience()).containsExactly(CLIENT_ID);
        assertThat(idToken.getSubject()).isEqualTo("carol");
        assertThat(idToken.getIssuedAt()).isNotNull();
        assertThat(idToken.getExpiresAt()).isAfter(idToken.getIssuedAt());
        assertThat(idToken.getClaimAsString("nonce")).isEqualTo("n-0123456789");
    }

    @Test
    void 認可要求にnonceが無ければIDトークンにnonceを入れない() throws Exception {
        JsonNode tokens = body(mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn());

        assertThat(decoder().decode(tokens.path("id_token").asText()).hasClaim("nonce")).isFalse();
    }

    // --- 認可エンドポイント（RFC 6749 §4.1.2.1） ---

    @Test
    void 認可コードの応答には認可要求のstateをそのまま返す() throws Exception {
        MultiValueMap<String, String> params = redirectParams(mvc.perform(withPkce(authorize("openid", null))).andReturn());

        assertThat(params.getFirst("code")).isNotEmpty();
        assertThat(params.getFirst("state")).isEqualTo("s");
    }

    @Test
    void 登録済みのredirect_uriへのエラーはstateを付けて返し認可コードを出さない() throws Exception {
        MvcResult result = mvc.perform(withPkce(authorize("openid unknown_scope", null))).andReturn();

        MultiValueMap<String, String> params = redirectParams(result);
        assertThat(params.getFirst("error")).isEqualTo("invalid_scope");
        assertThat(params.getFirst("state")).isEqualTo("s");
        assertThat(params.containsKey("code")).isFalse();
    }

    // --- クリックジャッキング（RFC 6749 §10.13） ---

    @Test
    void ログイン画面は他のサイトの枠に入れさせない() throws Exception {
        MvcResult result = mvc.perform(get("/login")).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(result.getResponse().getHeader("X-Frame-Options")).isIn("DENY", "SAMEORIGIN");
    }

    @Test
    void 同意画面は他のサイトの枠に入れさせない() throws Exception {
        // openid の他に profile を求めると、requireAuthorizationConsent(true) のクライアントでは同意画面（別のフィルタチェーン）が出る
        MvcResult result = mvc.perform(withPkce(authorize("openid profile", null))).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(result.getResponse().getContentAsString(StandardCharsets.UTF_8)).contains("consent");
        assertThat(result.getResponse().getHeader("X-Frame-Options")).isIn("DENY", "SAMEORIGIN");
    }

    // --- 認可コードの寿命（RFC 6749 §4.1.2：最長10分を推奨） ---

    @Test
    void 認可コードの寿命は10分以内() throws Exception {
        String code = code(null);

        OAuth2Authorization authorization = authorizations.findByToken(code, new OAuth2TokenType(OAuth2ParameterNames.CODE));
        OAuth2AuthorizationCode token = authorization.getToken(OAuth2AuthorizationCode.class).getToken();
        assertThat(Duration.between(token.getIssuedAt(), token.getExpiresAt())).isPositive().isLessThanOrEqualTo(Duration.ofMinutes(10));
    }

    // --- 認可コードとクライアントの結び付き（RFC 6749 §4.1.3） ---

    @Test
    void 別のクライアントに出した認可コードでは交換しない() throws Exception {
        String otherId = "other-client-" + UUID.randomUUID();
        String otherSecret = "other-client-secret-0123456789abcdef";
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(otherId)
                .clientSecret(passwordEncoder.encode(otherSecret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(REDIRECT)
                .scope(OidcScopes.OPENID)
                .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                .build());
        String code = code(null);

        MvcResult result = mvc.perform(tokenRequest(code).with(httpBasic(otherId, otherSecret))).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        assertThat(body(result).path("error").asText()).isEqualTo("invalid_grant");
        assertThat(body(result).has("access_token")).isFalse();
        // invalid_grant（400）＝クライアントの認証は通ったうえで、コードとクライアントが結び付かないので拒んだ（認証の失敗なら 401 invalid_client）
    }

    // --- 補助 ---

    /** Spring Authorization Server は認可要求のパラメータをクエリ文字列からだけ読むので queryParam で渡す。 */
    private static MockHttpServletRequestBuilder authorize(String scope, String nonce) {
        MockHttpServletRequestBuilder request = get("/oauth2/authorize").with(user("carol"))
                .queryParam("response_type", "code").queryParam("client_id", CLIENT_ID).queryParam("scope", scope)
                .queryParam("redirect_uri", REDIRECT).queryParam("state", "s");
        return nonce == null ? request : request.queryParam("nonce", nonce);
    }

    private static MockHttpServletRequestBuilder withPkce(MockHttpServletRequestBuilder request) throws Exception {
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
        return request.queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256");
    }

    private String code(String nonce) throws Exception {
        MultiValueMap<String, String> params = redirectParams(mvc.perform(withPkce(authorize("openid", nonce))).andReturn());
        assertThat(params.getFirst("code")).as("認可コード（%s）", params).isNotEmpty();
        return params.getFirst("code");
    }

    private static MultiValueMap<String, String> redirectParams(MvcResult result) {
        String location = result.getResponse().getHeader("Location");
        assertThat(location).as("status=%s", result.getResponse().getStatus()).startsWith(REDIRECT + "?");
        return UriComponentsBuilder.fromUriString(location).build().getQueryParams();
    }

    private static MockHttpServletRequestBuilder tokenRequest(String code) {
        return post("/oauth2/token").param("grant_type", "authorization_code").param("code", code)
                .param("redirect_uri", REDIRECT).param("code_verifier", VERIFIER);
    }

    /** JWKS と同じ鍵の集合で検証する（署名・期限）。 */
    private NimbusJwtDecoder decoder() {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, jwkSource));
        return new NimbusJwtDecoder(processor);
    }

    private JsonNode body(MvcResult result) throws Exception {
        return json.readTree(result.getResponse().getContentAsString(StandardCharsets.UTF_8));
    }

    private static List<String> texts(JsonNode array) {
        List<String> values = new ArrayList<>();
        array.forEach((node) -> values.add(node.asText()));
        return values;
    }
}
