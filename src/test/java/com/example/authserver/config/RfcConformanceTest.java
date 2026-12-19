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
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;
import org.springframework.http.MediaType;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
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

            // 設定した issuer（テストでは http://localhost）で取りに行ったので一致する（Discovery §4.3・RFC 8414 §3.3）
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

    @Test
    void 発行者は設定で固定し要求のHostやスキームでは変わらない() throws Exception {
        RequestPostProcessor otherHost = (request) -> {
            request.setScheme("https");
            request.setServerName("other-name.example");
            request.setServerPort(443);
            return request;
        };
        for (String path : List.of("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")) {
            JsonNode meta = body(mvc.perform(get(path).with(otherHost)).andReturn());
            assertThat(meta.path("issuer").asText()).as(path).isEqualTo("http://localhost");
            assertThat(meta.path("token_endpoint").asText()).as(path).startsWith("http://localhost/");
        }
        MultiValueMap<String, String> params = redirectParams(mvc.perform(withPkce(authorize("openid", null)).with(otherHost)).andReturn());
        assertThat(UriUtils.decode(params.getFirst("iss"), StandardCharsets.UTF_8)).isEqualTo("http://localhost");
        JsonNode tokens = body(mvc.perform(tokenRequest(params.getFirst("code")).with(httpBasic(CLIENT_ID, SECRET)).with(otherHost)).andReturn());
        assertThat(decoder().decode(tokens.path("id_token").asText()).getIssuer().toString()).isEqualTo("http://localhost");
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

    // --- DPoP は使わない（docs/harness.md §7.5 の判断3・§7.16） ---

    @Test
    void メタデータにDPoPとPARを出さない() throws Exception {
        for (String path : List.of("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")) {
            JsonNode meta = body(mvc.perform(get(path)).andReturn());
            assertThat(meta.has("dpop_signing_alg_values_supported")).as(path).isFalse();
            assertThat(meta.has("pushed_authorization_request_endpoint")).as(path).isFalse();
        }
    }

    @Test
    void トークンの要求のDPoPヘッダーは無視してBearerで返す() throws Exception {
        // 取り除かなければ、読めない証明は invalid_dpop_proof（400）になる
        MvcResult result = mvc.perform(tokenRequest(code(null)).header("DPoP", "not-a-dpop-proof").with(httpBasic(CLIENT_ID, SECRET))).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(result).path("token_type").asText()).isEqualToIgnoringCase("Bearer");
        assertThat(decoder().decode(body(result).path("access_token").asText()).getClaims()).doesNotContainKey("cnf");
    }

    @Test
    void メタデータの項目は決めたものだけを出す() throws Exception {
        // ライブラリを上げて項目が黙って増える・減るのに気づく（SAS 1.5 で DPoP が増えた。docs/harness.md §7.16）。
        // 意図して変えるときは、このリストと docs/rfc-conformance.md の行を一緒に直す
        Set<String> common = Set.of("issuer", "authorization_endpoint", "authorization_response_iss_parameter_supported",
                "code_challenge_methods_supported", "device_authorization_endpoint", "grant_types_supported",
                "introspection_endpoint", "introspection_endpoint_auth_methods_supported", "jwks_uri", "response_types_supported",
                "revocation_endpoint", "revocation_endpoint_auth_methods_supported",
                "tls_client_certificate_bound_access_tokens", "token_endpoint", "token_endpoint_auth_methods_supported");
        Set<String> oidcOnly = Set.of("end_session_endpoint", "id_token_signing_alg_values_supported", "scopes_supported",
                "subject_types_supported", "userinfo_endpoint");
        Set<String> oidc = new java.util.HashSet<>(common);
        oidc.addAll(oidcOnly);

        assertThat(fieldNames(body(mvc.perform(get("/.well-known/oauth-authorization-server")).andReturn())))
                .containsExactlyInAnyOrderElementsOf(common);
        assertThat(fieldNames(body(mvc.perform(get("/.well-known/openid-configuration")).andReturn())))
                .containsExactlyInAnyOrderElementsOf(oidc);
    }

    private static List<String> fieldNames(JsonNode node) {
        List<String> names = new java.util.ArrayList<>();
        node.fieldNames().forEachRemaining(names::add);
        return names;
    }

    @Test
    void PARの窓口は開かずrequest_uriを出さない() throws Exception {
        // RFC 9126 §2：開いていれば、クライアントを認証した正しい要求に 201 と request_uri を返す
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
        MvcResult result = mvc.perform(post("/oauth2/par").with(httpBasic(CLIENT_ID, SECRET))
                .param("response_type", "code").param("client_id", CLIENT_ID).param("redirect_uri", REDIRECT)
                .param("scope", "openid").param("code_challenge", challenge).param("code_challenge_method", "S256")).andReturn();

        assertThat(result.getResponse().getStatus()).isNotEqualTo(201);
        assertThat(result.getResponse().getContentAsString()).doesNotContain("request_uri");
    }

    @Test
    void userinfoはDPoPの方式では答えない() throws Exception {
        // 出すトークンは Bearer（cnf なし）。DPoP の方式で来たら断り、DPoP を求める応答もしない
        String accessToken = body(mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn())
                .path("access_token").asText();

        MvcResult result = mvc.perform(get("/userinfo").accept(MediaType.APPLICATION_JSON)
                .header("Authorization", "DPoP " + accessToken).header("DPoP", "not-a-dpop-proof")).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(401);
        assertThat(result.getResponse().getHeader("WWW-Authenticate")).startsWith("Bearer").doesNotContainIgnoringCase("dpop");
    }

    @Test
    void トークンの要求の引数のdpop_proofも無視してBearerで返す() throws Exception {
        MvcResult result = mvc.perform(tokenRequest(code(null)).param("dpop_proof", "not-a-dpop-proof")
                .param("dpop_method", "POST").param("dpop_target_uri", "http://localhost/oauth2/token")
                .with(httpBasic(CLIENT_ID, SECRET))).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(result).path("token_type").asText()).isEqualToIgnoringCase("Bearer");
        assertThat(decoder().decode(body(result).path("access_token").asText()).getClaims()).doesNotContainKey("cnf");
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
        String[] other = otherClient();
        String otherId = other[0];
        String otherSecret = other[1];
        String code = code(null);

        MvcResult result = mvc.perform(tokenRequest(code).with(httpBasic(otherId, otherSecret))).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        assertThat(body(result).path("error").asText()).isEqualTo("invalid_grant");
        assertThat(body(result).has("access_token")).isFalse();
        // invalid_grant（400）＝クライアントの認証は通ったうえで、コードとクライアントが結び付かないので拒んだ（認証の失敗なら 401 invalid_client）
    }

    // --- 同意（RFC 6749 §10.2） ---

    @Test
    void 同意しなければ認可コードを出さずaccess_deniedをstateを付けて返す() throws Exception {
        String user = "consent-" + UUID.randomUUID();
        String consentState = consentState(user);

        // 同意画面で何も選ばずに送る（openid だけは同意なしで許される scope）
        MvcResult result = mvc.perform(post("/oauth2/authorize").with(user(user))
                .param("client_id", CLIENT_ID).param("state", consentState)).andReturn();

        MultiValueMap<String, String> params = redirectParams(result);
        assertThat(params.getFirst("error")).isEqualTo("access_denied");
        assertThat(params.getFirst("state")).isEqualTo("s");
        assertThat(params.containsKey("code")).isFalse();
    }

    @Test
    void 同意の前には認可コードを出さず同意したら出す() throws Exception {
        String user = "consent-" + UUID.randomUUID();
        MvcResult page = mvc.perform(withPkce(authorize(user, "openid profile", null))).andReturn();
        assertThat(page.getResponse().getStatus()).isEqualTo(200);
        assertThat(page.getResponse().getHeader("Location")).isNull();     // 同意の前はどこへも転送しない

        MvcResult result = mvc.perform(post("/oauth2/authorize").with(user(user))
                .param("client_id", CLIENT_ID).param("state", hiddenState(page)).param("scope", "profile")).andReturn();

        MultiValueMap<String, String> params = redirectParams(result);
        assertThat(params.getFirst("code")).isNotEmpty();
        assertThat(params.getFirst("state")).isEqualTo("s");
    }

    // --- userinfo（OpenID Connect Core 1.0 §5.3） ---

    @Test
    void userinfoはアクセストークンで答えsubがIDトークンと同じ() throws Exception {
        JsonNode tokens = body(mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn());
        String sub = decoder().decode(tokens.path("id_token").asText()).getSubject();

        MvcResult result = mvc.perform(get("/userinfo").header("Authorization", "Bearer " + tokens.path("access_token").asText())).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(result).path("sub").asText()).isEqualTo(sub);
    }

    @Test
    void userinfoはトークンが無いか取り消されていれば答えない() throws Exception {
        assertThat(mvc.perform(get("/userinfo").accept(MediaType.APPLICATION_JSON)).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertUnauthorized(mvc.perform(get("/userinfo")).andReturn());    // Accept なしでも 401（ログイン画面へ転送しない）

        String accessToken = body(mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn())
                .path("access_token").asText();
        revoke(accessToken, httpBasic(CLIENT_ID, SECRET));

        MvcResult result = mvc.perform(get("/userinfo").accept(MediaType.APPLICATION_JSON).header("Authorization", "Bearer " + accessToken)).andReturn();
        assertThat(result.getResponse().getStatus()).isEqualTo(401);
        assertThat(result.getResponse().getContentAsString(StandardCharsets.UTF_8)).doesNotContain("\"sub\"");
    }

    @Test
    void 未ログインのブラウザはログイン画面へ転送し機械の要求には401を返す() throws Exception {
        // ブラウザと同じ Accept（*/* を含む）ならログイン画面へ
        MvcResult browser = mvc.perform(anonymousAuthorize()
                .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")).andReturn();
        assertThat(browser.getResponse().getStatus()).isEqualTo(302);
        assertThat(browser.getResponse().getHeader("Location")).endsWith(SecurityConstants.LOGIN_URL);

        // Accept なし（機械）は 401（ログイン画面へ転送しない）
        assertThat(mvc.perform(anonymousAuthorize()).andReturn().getResponse().getStatus()).isEqualTo(401);
    }

    /** ログインしていない認可要求（要求ごとに作る。ビルダーを使い回すとパラメータが重なる）。 */
    private static MockHttpServletRequestBuilder anonymousAuthorize() throws Exception {
        return withPkce(get("/oauth2/authorize")
                .queryParam("response_type", "code").queryParam("client_id", CLIENT_ID).queryParam("scope", "openid")
                .queryParam("redirect_uri", REDIRECT).queryParam("state", "s"));
    }

    // --- 取り消し（RFC 7009） ---

    @Test
    void 取り消しはクライアントを認証しそのクライアントのトークンだけを取り消す() throws Exception {
        String accessToken = body(mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn())
                .path("access_token").asText();
        String[] other = otherClient();

        // 認証なし・別のクライアントでは取り消さない
        assertThat(mvc.perform(post("/oauth2/revoke").accept(MediaType.APPLICATION_JSON).param("token", accessToken))
                .andReturn().getResponse().getStatus()).isEqualTo(401);
        assertUnauthorized(mvc.perform(post("/oauth2/revoke").param("token", accessToken)).andReturn());
        assertThat(mvc.perform(post("/oauth2/revoke").with(httpBasic(other[0], other[1])).param("token", accessToken))
                .andReturn().getResponse().getStatus()).isIn(400, 401);
        assertThat(active(accessToken)).isTrue();

        // 自分のクライアントなら取り消せる（対照）
        revoke(accessToken, httpBasic(CLIENT_ID, SECRET));
        assertThat(active(accessToken)).isFalse();
    }

    // --- introspection（RFC 7662 §2.1・§4） ---

    @Test
    void introspectionは認証の無い呼び出し元には答えない() throws Exception {
        String accessToken = body(mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn())
                .path("access_token").asText();

        MvcResult result = mvc.perform(post("/oauth2/introspect").accept(MediaType.APPLICATION_JSON).param("token", accessToken)).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(401);
        assertUnauthorized(mvc.perform(post("/oauth2/introspect").param("token", accessToken)).andReturn());
        assertThat(result.getResponse().getContentAsString(StandardCharsets.UTF_8)).doesNotContain("\"active\"");
        assertThat(active(accessToken)).isTrue();   // 対照：認証すれば答える
    }

    // --- acr（OpenID Connect Core 1.0 §2） ---

    @Test
    void acrはパスワードでログインしたらパスワードを示す() throws Exception {
        JsonNode tokens = body(mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn());

        assertThat(decoder().decode(tokens.path("id_token").asText()).getClaimAsString("acr")).isEqualTo(SecurityConstants.ACR_PASSWORD);
    }

    @Test
    void acrはパスキーでログインしたらパスキーを示す() throws Exception {
        WebAuthnAuthentication passkey = new WebAuthnAuthentication(ImmutablePublicKeyCredentialUserEntity.builder()
                .name("carol").id(Bytes.random()).displayName("carol").build(), AuthorityUtils.createAuthorityList("ROLE_USER"));
        MultiValueMap<String, String> params = redirectParams(mvc.perform(withPkce(authorize("openid", null)).with(authentication(passkey))).andReturn());

        JsonNode tokens = body(mvc.perform(tokenRequest(params.getFirst("code")).with(httpBasic(CLIENT_ID, SECRET))).andReturn());

        assertThat(decoder().decode(tokens.path("id_token").asText()).getClaimAsString("acr")).isEqualTo(SecurityConstants.ACR_PASSKEY);
    }

    // --- amr（OpenID Connect Core 1.0 §2・RFC 8176。docs/harness.md §7.11 Q2） ---
    // 値は定数でなく文字で書く（アプリが判定に使う値なので、定数ごと変えたら落ちるようにする）

    @Test
    void amrはパスワードでログインしたらpwdを示す() throws Exception {
        JsonNode tokens = body(mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn());

        assertThat(decoder().decode(tokens.path("id_token").asText()).getClaimAsStringList("amr")).containsExactly("pwd");
    }

    @Test
    void amrはパスキーでログインしたらpopとuserを示す() throws Exception {
        WebAuthnAuthentication passkey = new WebAuthnAuthentication(ImmutablePublicKeyCredentialUserEntity.builder()
                .name("carol").id(Bytes.random()).displayName("carol").build(), AuthorityUtils.createAuthorityList("ROLE_USER"));
        MultiValueMap<String, String> params = redirectParams(mvc.perform(withPkce(authorize("openid", null)).with(authentication(passkey))).andReturn());

        JsonNode tokens = body(mvc.perform(tokenRequest(params.getFirst("code")).with(httpBasic(CLIENT_ID, SECRET))).andReturn());

        assertThat(decoder().decode(tokens.path("id_token").asText()).getClaimAsStringList("amr")).containsExactly("pop", "user");
    }

    @Test
    void パスキーでログインした認可は保存から読み戻せる() throws Exception {
        // ID トークンの claim は認可の保存（JSON）にも入り、読み戻すときに Jackson の allowlist で型を確かめる。
        // 読み戻しはトークンの交換では起きず、userinfo・リフレッシュ・取り消しで起きる。パスワードの経路は既存のテストが通っているので、
        // パスキーの経路もここで通す（claim に allowlist に無い型を入れたら落ちる。docs/harness.md §7.11）
        WebAuthnAuthentication passkey = new WebAuthnAuthentication(ImmutablePublicKeyCredentialUserEntity.builder()
                .name("carol").id(Bytes.random()).displayName("carol").build(), AuthorityUtils.createAuthorityList("ROLE_USER"));
        MultiValueMap<String, String> params = redirectParams(mvc.perform(withPkce(authorize("openid", null)).with(authentication(passkey))).andReturn());
        JsonNode tokens = body(mvc.perform(tokenRequest(params.getFirst("code")).with(httpBasic(CLIENT_ID, SECRET))).andReturn());

        MvcResult result = mvc.perform(get("/userinfo").header("Authorization", "Bearer " + tokens.path("access_token").asText())).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(result).path("sub").asText()).isEqualTo("carol");
    }

    // --- 認可の応答の iss（RFC 9207） ---

    @Test
    void 認可の応答とエラーには発行者のissを付けメタデータでも示す() throws Exception {
        String issuer = body(mvc.perform(get("/.well-known/openid-configuration")).andReturn()).path("issuer").asText();

        MultiValueMap<String, String> ok = redirectParams(mvc.perform(withPkce(authorize("openid", null))).andReturn());
        MultiValueMap<String, String> error = redirectParams(mvc.perform(withPkce(authorize("openid unknown_scope", null))).andReturn());

        assertThat(ok.getFirst("code")).isNotEmpty();
        assertThat(UriUtils.decode(ok.getFirst("iss"), StandardCharsets.UTF_8)).isEqualTo(issuer);
        assertThat(error.getFirst("error")).isEqualTo("invalid_scope");
        assertThat(UriUtils.decode(error.getFirst("iss"), StandardCharsets.UTF_8)).isEqualTo(issuer);
        for (String path : List.of("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")) {
            assertThat(body(mvc.perform(get(path)).andReturn()).path("authorization_response_iss_parameter_supported").asBoolean())
                    .as(path).isTrue();
        }
    }

    // --- RP-Initiated Logout（OpenID Connect RP-Initiated Logout 1.0 §2・§3） ---

    @Test
    void ログアウト後の戻り先は登録したものと完全一致のときだけ転送する() throws Exception {
        String idToken = body(mvc.perform(tokenRequest(code(null)).with(httpBasic(CLIENT_ID, SECRET))).andReturn())
                .path("id_token").asText();

        MvcResult ok = mvc.perform(get("/connect/logout").queryParam("id_token_hint", idToken)
                .queryParam("post_logout_redirect_uri", "http://127.0.0.1:9000/").queryParam("state", "s")).andReturn();
        assertThat(ok.getResponse().getHeader("Location")).as("status=%s", ok.getResponse().getStatus())
                .isEqualTo("http://127.0.0.1:9000/?state=s");

        // 登録の無い戻り先（別のサイト・別のポート・パスの足し込み）へは転送しない。ログアウトの戻り先は loopback でもポートを問わない例外が無い
        for (String bad : new String[] {"https://evil.example/", "http://127.0.0.1:9001/", "http://127.0.0.1:9000/evil"}) {
            MvcResult result = mvc.perform(get("/connect/logout").queryParam("id_token_hint", idToken)
                    .queryParam("post_logout_redirect_uri", bad)).andReturn();
            assertThat(result.getResponse().getStatus()).as(bad).isEqualTo(400);
            assertThat(result.getResponse().getHeader("Location")).as(bad).isNull();
        }
    }

    // --- 補助 ---

    /** Spring Authorization Server は認可要求のパラメータをクエリ文字列からだけ読むので queryParam で渡す。 */
    private static MockHttpServletRequestBuilder authorize(String scope, String nonce) {
        return authorize("carol", scope, nonce);
    }

    private static MockHttpServletRequestBuilder authorize(String username, String scope, String nonce) {
        MockHttpServletRequestBuilder request = get("/oauth2/authorize").with(user(username))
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

    /** 同意画面を出し、そのフォームが持つ state（同意の要求を指す値。認可要求の state とは別）を返す。 */
    private String consentState(String username) throws Exception {
        MvcResult page = mvc.perform(withPkce(authorize(username, "openid profile", null))).andReturn();
        assertThat(page.getResponse().getStatus()).as("同意画面").isEqualTo(200);
        return hiddenState(page);
    }

    private static String hiddenState(MvcResult page) throws Exception {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("name=\"state\"\\s+value=\"([^\"]+)\"")
                .matcher(page.getResponse().getContentAsString(StandardCharsets.UTF_8));
        assertThat(m.find()).as("同意画面の state").isTrue();
        return m.group(1);
    }

    /** Accept の無い（機械の）要求にも 401 で答え、本文にトークンや利用者の情報が無い。 */
    private static void assertUnauthorized(MvcResult result) throws Exception {
        assertThat(result.getResponse().getStatus()).isEqualTo(401);
        assertThat(result.getResponse().getContentAsString(StandardCharsets.UTF_8)).doesNotContain("\"active\"", "\"sub\"");
    }

    /** 2つ目のクライアントを登録して {client_id, secret} を返す。 */
    private String[] otherClient() {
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
        return new String[] {otherId, otherSecret};
    }

    private void revoke(String token, RequestPostProcessor clientAuth) throws Exception {
        assertThat(mvc.perform(post("/oauth2/revoke").with(clientAuth).param("token", token)).andReturn().getResponse().getStatus())
                .isEqualTo(200);
    }

    private boolean active(String token) throws Exception {
        return body(mvc.perform(post("/oauth2/introspect").with(httpBasic(CLIENT_ID, SECRET)).param("token", token)).andReturn())
                .path("active").asBoolean();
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
