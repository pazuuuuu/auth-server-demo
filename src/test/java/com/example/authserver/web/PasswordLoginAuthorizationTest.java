package com.example.authserver.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;

import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * 本物のパスワードのログイン（フォーム・DB の利用者）から、同意・認可コード・トークンまで通す。
 * 他のテストは {@code user("…")}（Spring の User）でログインしたことにするので、DB の利用者を認可の保存に入れたときの不具合を見逃していた
 * （テスト用 RP で見つけた。docs/test-rp.md）。
 */
@SpringBootTest
@AutoConfigureMockMvc
class PasswordLoginAuthorizationTest {

    private static final String CLIENT_ID = "oidc-client";
    private static final String SECRET = "test-only-client-secret-0123456789abcdef";
    private static final String REDIRECT = "https://oidcdebugger.com/debug";
    private static final String VERIFIER = "verifier-0123456789-0123456789-0123456789-abcdef";
    private static final String PASSWORD = "FrankPassphrase-2026";

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Autowired
    PasswordEncoder encoder;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    JwtDecoder jwtDecoder;

    private final ObjectMapper json = new ObjectMapper();

    @Test
    void パスワードでログインした利用者は同意してトークンを受け取れ保存に資格情報を残さない() throws Exception {
        String username = "frank-" + UUID.randomUUID();
        String hash = encoder.encode(PASSWORD);
        String userId = users.save(new User(username, hash, true)).getUserId();

        MockHttpSession session = (MockHttpSession) mvc.perform(formLogin().user(username).password(PASSWORD))
                .andReturn().getRequest().getSession();

        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
        MvcResult consentPage = mvc.perform(get("/oauth2/authorize").session(session)
                        .queryParam("response_type", "code").queryParam("client_id", CLIENT_ID)
                        .queryParam("scope", "openid profile").queryParam("redirect_uri", REDIRECT).queryParam("state", "s")
                        .queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256"))
                .andReturn();
        assertThat(consentPage.getResponse().getStatus()).as("同意画面").isEqualTo(200);
        java.util.regex.Matcher state = java.util.regex.Pattern.compile("name=\"state\"\\s+value=\"([^\"]+)\"")
                .matcher(consentPage.getResponse().getContentAsString(StandardCharsets.UTF_8));
        assertThat(state.find()).isTrue();

        // 同意を送ると、保存した認可を読み直す（ここで DB の利用者を読めずに 500 になっていた）
        MvcResult consented = mvc.perform(post("/oauth2/authorize").session(session).with(csrf())
                .param("client_id", CLIENT_ID).param("state", state.group(1)).param("scope", "profile")).andReturn();
        String location = consented.getResponse().getHeader("Location");
        assertThat(location).as("status=%s", consented.getResponse().getStatus()).startsWith(REDIRECT + "?");
        MultiValueMap<String, String> params = UriComponentsBuilder.fromUriString(location).build().getQueryParams();
        assertThat(params.getFirst("code")).isNotEmpty();

        JsonNode tokens = json.readTree(mvc.perform(post("/oauth2/token").with(httpBasic(CLIENT_ID, SECRET))
                        .param("grant_type", "authorization_code").param("code", params.getFirst("code"))
                        .param("redirect_uri", REDIRECT).param("code_verifier", VERIFIER))
                .andReturn().getResponse().getContentAsString());
        // sub は変わらない内部 ID（利用者名ではない。docs/harness.md §7.14）
        assertThat(jwtDecoder.decode(tokens.path("id_token").asText()).getSubject()).isEqualTo(userId).isNotEqualTo(username);

        // 認可の保存（oauth2_authorization の attributes）に、パスワードのハッシュを残さない
        String attributes = jdbc.queryForObject(
                "select attributes from oauth2_authorization where principal_name = ?", String.class, userId);
        assertThat(attributes).contains(userId).doesNotContain(hash);
    }
}
