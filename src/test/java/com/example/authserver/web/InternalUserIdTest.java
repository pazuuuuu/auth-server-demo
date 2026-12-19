package com.example.authserver.web;

import com.example.authserver.data.InternalUserIdMigrationAccess;
import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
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
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * 変わらない内部 ID（docs/harness.md §7.14・Q4）。sub・認可と同意の principal_name はこの ID で、利用者名を変えても続く。
 * ログインは今までどおり利用者名で行い、利用者名の欄に ID を入れてもログインさせない。
 */
@SpringBootTest
@AutoConfigureMockMvc
class InternalUserIdTest {

    private static final String CLIENT_ID = "oidc-client";
    private static final String SECRET = "test-only-client-secret-0123456789abcdef";
    private static final String REDIRECT = "https://oidcdebugger.com/debug";
    private static final String VERIFIER = "verifier-0123456789-0123456789-0123456789-abcdef";
    private static final String PASSWORD = "GracePassphrase-2026";

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Autowired
    PasswordEncoder encoder;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    TransactionTemplate transactions;

    @Autowired
    JwtDecoder jwtDecoder;

    private final ObjectMapper json = new ObjectMapper();
    private String username;
    private String userId;

    @BeforeEach
    void setUp() {
        username = "grace-" + UUID.randomUUID();
        userId = users.save(new User(username, encoder.encode(PASSWORD), true)).getUserId();
    }

    @Test
    void 内部IDはランダムなUUIDで利用者ごとに違う() {
        UUID id = UUID.fromString(userId);
        assertThat(id.version()).isEqualTo(4);  // 作った時刻を含まない（§7.14 D2）
        assertThat(userId).isEqualTo(id.toString());
        assertThat(users.save(new User("other-" + UUID.randomUUID(), "x", true)).getUserId()).isNotEqualTo(userId);
    }

    @Test
    void 利用者名の欄に内部IDを入れてもログインさせない() throws Exception {
        mvc.perform(formLogin().user(userId).password(PASSWORD)).andExpect(unauthenticated());
    }

    @Test
    void 利用者名を変えてもsubは変わらず同意も続く() throws Exception {
        MockHttpSession first = loginWithPassword(username);
        String sub = idTokenSubject(first, true);
        assertThat(sub).isEqualTo(userId);

        jdbc.update("UPDATE users SET username = ? WHERE username = ?", username + "-renamed", username);

        // 新しい利用者名でログインし直す。同意は内部 ID で保存してあるので、同意の画面を出さずに認可コードを返す
        MockHttpSession second = loginWithPassword(username + "-renamed");
        assertThat(idTokenSubject(second, false)).isEqualTo(sub);
    }

    @Test
    void 移し替えは内部IDを埋めパスキーの利用者を書き換え利用者名で保存した認可と同意を消す() {
        // v0.19 までの形を作る：id の無い利用者・利用者名を指すパスキーの利用者・利用者名で保存した認可と同意
        String legacy = "legacy-" + UUID.randomUUID();
        String handle = "h-" + UUID.randomUUID();
        jdbc.execute("ALTER TABLE users ALTER COLUMN id DROP NOT NULL");
        try {
            jdbc.update("INSERT INTO users (username, id, password, enabled) VALUES (?, NULL, 'x', TRUE)", legacy);
            jdbc.update("INSERT INTO user_entities (id, name, display_name) VALUES (?, ?, ?)", handle, legacy, legacy);
            jdbc.update("INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type)"
                    + " VALUES (?, 'c', ?, 'authorization_code')", "a-" + handle, legacy);
            jdbc.update("INSERT INTO oauth2_rotated_refresh_token (token_hash, authorization_id, expires_at)"
                    + " VALUES (?, ?, CURRENT_TIMESTAMP)", "t-" + handle, "a-" + handle);
            jdbc.update("INSERT INTO oauth2_authorization_consent (registered_client_id, principal_name, authorities)"
                    + " VALUES ('c', ?, 'SCOPE_profile')", legacy);
            // 残す行：内部 ID を指す同意と認可・利用者ではない principal（クライアントの認可。利用者名と同じ名前でも）・ほかの名前
            jdbc.update("INSERT INTO oauth2_authorization_consent (registered_client_id, principal_name, authorities)"
                    + " VALUES ('c', ?, 'SCOPE_profile')", userId);
            jdbc.update("INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type)"
                    + " VALUES (?, 'c', ?, 'authorization_code')", "keep-id-" + handle, userId);
            jdbc.update("INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type)"
                    + " VALUES (?, 'c', ?, 'client_credentials')", "keep-cc-" + handle, legacy);
            jdbc.update("INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type)"
                    + " VALUES (?, 'c', 'some-client', 'client_credentials')", "keep-client-" + handle);
            jdbc.update("INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type)"
                    + " VALUES (?, 'c', 'not-a-user', 'authorization_code')", "keep-other-" + handle);
        } finally {
            InternalUserIdMigrationAccess.migrate(jdbc, transactions);
            InternalUserIdMigrationAccess.migrate(jdbc, transactions);  // 2回動かしても同じ
        }

        String assigned = users.findById(legacy).orElseThrow().getUserId();
        assertThat(UUID.fromString(assigned).version()).isEqualTo(4);
        assertThat(jdbc.queryForObject("SELECT name FROM user_entities WHERE id = ?", String.class, handle)).isEqualTo(assigned);
        assertThat(count("oauth2_authorization", "id", "a-" + handle)).isZero();
        assertThat(count("oauth2_authorization_consent", "principal_name", legacy)).isZero();
        assertThat(count("oauth2_rotated_refresh_token", "authorization_id", "a-" + handle)).isZero();
        assertThat(count("oauth2_authorization_consent", "principal_name", userId)).isEqualTo(1);
        assertThat(count("oauth2_authorization", "id", "keep-id-" + handle)).isEqualTo(1);
        assertThat(count("oauth2_authorization", "id", "keep-cc-" + handle)).isEqualTo(1);
        assertThat(count("oauth2_authorization", "id", "keep-client-" + handle)).isEqualTo(1);
        assertThat(count("oauth2_authorization", "id", "keep-other-" + handle)).isEqualTo(1);
        // id はもう NULL にできない
        assertThat(jdbc.queryForObject("SELECT is_nullable FROM information_schema.columns WHERE table_name = 'users' AND column_name = 'id'",
                String.class)).isEqualTo("NO");
    }

    // --- 道具 ---

    private int count(String table, String column, String value) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM " + table + " WHERE " + column + " = ?", Integer.class, value);
    }

    private MockHttpSession loginWithPassword(String name) throws Exception {
        return (MockHttpSession) mvc.perform(formLogin().user(name).password(PASSWORD)).andReturn().getRequest().getSession();
    }

    /** 認可コードのフローを通して ID トークンの sub を返す。consent が true なら同意の画面を通す（false なら出ないことを確かめる） */
    private String idTokenSubject(MockHttpSession session, boolean consent) throws Exception {
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
        MvcResult authorize = mvc.perform(get("/oauth2/authorize").session(session)
                        .queryParam("response_type", "code").queryParam("client_id", CLIENT_ID)
                        .queryParam("scope", "openid profile").queryParam("redirect_uri", REDIRECT).queryParam("state", "s")
                        .queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256"))
                .andReturn();
        String location;
        if (consent) {
            assertThat(authorize.getResponse().getStatus()).as("同意画面").isEqualTo(200);
            java.util.regex.Matcher state = java.util.regex.Pattern.compile("name=\"state\"\\s+value=\"([^\"]+)\"")
                    .matcher(authorize.getResponse().getContentAsString(StandardCharsets.UTF_8));
            assertThat(state.find()).isTrue();
            location = mvc.perform(post("/oauth2/authorize").session(session).with(csrf())
                    .param("client_id", CLIENT_ID).param("state", state.group(1)).param("scope", "profile"))
                    .andReturn().getResponse().getHeader("Location");
        } else {
            assertThat(authorize.getResponse().getStatus()).as("同意画面を出さない").isEqualTo(302);
            location = authorize.getResponse().getHeader("Location");
        }
        assertThat(location).startsWith(REDIRECT + "?");
        String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
        JsonNode tokens = json.readTree(mvc.perform(post("/oauth2/token").with(httpBasic(CLIENT_ID, SECRET))
                        .param("grant_type", "authorization_code").param("code", code)
                        .param("redirect_uri", REDIRECT).param("code_verifier", VERIFIER))
                .andReturn().getResponse().getContentAsString());
        String sub = jwtDecoder.decode(tokens.path("id_token").asText()).getSubject();
        // アクセストークンと userinfo の sub も同じ（OIDC Core §5.3.2）
        String accessToken = tokens.path("access_token").asText();
        assertThat(jwtDecoder.decode(accessToken).getSubject()).isEqualTo(sub);
        assertThat(json.readTree(mvc.perform(get("/userinfo").header("Authorization", "Bearer " + accessToken))
                .andReturn().getResponse().getContentAsString()).path("sub").asText()).isEqualTo(sub);
        return sub;
    }
}
