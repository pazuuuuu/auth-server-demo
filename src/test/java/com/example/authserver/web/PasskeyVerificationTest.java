package com.example.authserver.web;

import com.example.authserver.config.PasskeyRelyingPartyOperations;
import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;
import com.example.authserver.web.SoftwareAuthenticator.Response;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.UUID;

import static com.example.authserver.web.SoftwareAuthenticator.BE;
import static com.example.authserver.web.SoftwareAuthenticator.UP;
import static com.example.authserver.web.SoftwareAuthenticator.UV;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;

/**
 * パスキー（WebAuthn Level 3 §7.1 登録・§7.2 認証）の検証。正しい応答は通り、1か所でも違う応答は
 * 登録しない・ログインさせない・署名カウンタを変えないことを確かめる（docs/harness.md §7.11）。
 * 応答は {@link SoftwareAuthenticator} で作る（本物の認証器と同じ形・ES256・attestation は none）。
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(PasskeyVerificationTest.Clocks.class)
class PasskeyVerificationTest {

    private static final Duration LIFETIME = PasskeyRelyingPartyOperations.CHALLENGE_LIFETIME;
    private static final int OK = 200;
    /** 検証で落とした登録は 400（§7.18）。500 にすると、利用者の誤りや攻撃の試みがサーバの故障に数えられる */
    private static final int REJECTED = 400;
    private static final String SECURITY_CONTEXT = HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY;

    @TestConfiguration
    static class Clocks {
        @Bean
        MutableClock clock() {
            return new MutableClock(Instant.now());
        }
    }

    /** challenge の期限を確かめるために進められる時計 */
    static final class MutableClock extends Clock {
        private volatile Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Autowired
    PasswordEncoder encoder;

    @Autowired
    UserCredentialRepository credentials;

    @Autowired
    MutableClock clock;

    @Autowired
    org.springframework.jdbc.core.JdbcTemplate jdbc;

    private final ObjectMapper json = new ObjectMapper();
    private String username;
    private String userId;
    private SoftwareAuthenticator authenticator;

    @BeforeEach
    void setUp() {
        username = "pk-" + UUID.randomUUID();
        userId = users.save(new User(username, encoder.encode(UUID.randomUUID().toString()), true)).getUserId();
        authenticator = new SoftwareAuthenticator();
    }

    // --- オプション ---

    @Test
    void 登録のオプションはattestationを求めず期限を示しUVは必須にしない() throws Exception {
        JsonNode options = registrationOptions(new MockHttpSession());

        assertThat(options.path("authenticatorSelection").path("userVerification").asText()).isEqualTo("preferred");
        assertThat(options.path("attestation").asText()).isEqualTo("none");
        assertThat(options.path("timeout").asLong()).isBetween(60_000L, 300_000L);
        assertThat(options.path("challenge").asText()).isNotBlank();
    }

    @Test
    void 認証のオプションは期限を示しUVは必須にしない() throws Exception {
        JsonNode options = authenticationOptions(new MockHttpSession());

        assertThat(options.path("userVerification").asText()).isEqualTo("preferred");
        assertThat(options.path("timeout").asLong()).isBetween(60_000L, 300_000L);
    }

    @Test
    void 登録済みのパスキーは次の登録のオプションのexcludeCredentialsに入る() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);

        JsonNode excluded = registrationOptions(new MockHttpSession()).path("excludeCredentials");
        assertThat(excluded).hasSize(1);
        assertThat(excluded.get(0).path("id").asText()).isEqualTo(Bytes.fromBase64(
                java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(authenticator.credentialId())).toBase64UrlString());
    }

    // --- 登録（WebAuthn Level 3 §7.1） ---

    @Test
    void 正しい応答なら登録し公開鍵とBEとBSを保存する() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);

        CredentialRecord saved = stored();
        assertThat(saved).isNotNull();
        assertThat(saved.getPublicKey().getBytes()).isNotEmpty();
        assertThat(saved.isUvInitialized()).isTrue();
        // BE だけを立てて送った（BS は立てていない）。取り違えると落ちる
        assertThat(saved.isBackupEligible()).isTrue();
        assertThat(saved.isBackupState()).isFalse();
    }

    @Test
    void 認証用のtypeの応答では登録しない() throws Exception {
        assertNotRegistered(Response.registration().withType("webauthn.get"));
    }

    @Test
    void 許していないoriginの応答では登録しない() throws Exception {
        assertNotRegistered(Response.registration().withOrigin("https://evil.example"));
    }

    @Test
    void 別のRP_IDのハッシュの応答では登録しない() throws Exception {
        assertNotRegistered(Response.registration().withRpId("evil.example"));
    }

    @Test
    void UVが立っていない応答でも登録しUVなしとして残す() throws Exception {
        // UV は必須にしない（§7.11 Q5）。UV の無い認証器も登録でき、uv_initialized は false で残る
        assertThat(register(Response.registration().withFlags(UP | BE))).isEqualTo(OK);

        assertThat(stored().isUvInitialized()).isFalse();
    }

    @Test
    void UPが立っていない応答では登録しない() throws Exception {
        assertNotRegistered(Response.registration().withFlags(UV | BE));
    }

    @Test
    void 出していないchallengeの応答では登録しない() throws Exception {
        assertNotRegistered(Response.registration().withChallenge("AAAAAAAAAAAAAAAAAAAAAA"));
    }

    @Test
    void 期限を過ぎたchallengeでは登録しない() throws Exception {
        MockHttpSession session = new MockHttpSession();
        String challenge = registrationOptions(session).path("challenge").asText();
        clock.advance(LIFETIME.plusSeconds(1));

        assertThat(postRegistration(session, authenticator.registration(challenge, Response.registration()))).isEqualTo(REJECTED);
        assertThat(stored()).isNull();
    }

    @Test
    void 検証で落とした登録は400と成否だけを返し理由を書かない() throws Exception {
        MockHttpSession session = new MockHttpSession();
        String challenge = registrationOptions(session).path("challenge").asText();

        MvcResult result = postRegistrationResult(session,
                authenticator.registration(challenge, Response.registration().withOrigin("https://evil.example")));

        assertThat(result.getResponse().getStatus()).isEqualTo(REJECTED);
        assertThat(result.getResponse().getContentType()).startsWith(MediaType.APPLICATION_JSON_VALUE);
        // Spring の成功の応答（{"success":true}）と同じ形。どの検査で落ちたか（origin など）は返さない
        assertThat(result.getResponse().getContentAsString()).isEqualTo("{\"success\":false}");
        assertThat(stored()).isNull();
    }

    @Test
    void 読めないattestationObjectの応答も400で断り登録しない() throws Exception {
        MockHttpSession session = new MockHttpSession();
        String challenge = registrationOptions(session).path("challenge").asText();
        ObjectNode body = (ObjectNode) json.readTree(authenticator.registration(challenge, Response.registration()));
        // CBOR として読めない 3 バイト（webauthn4j は DataConversionException を投げる）
        ((ObjectNode) body.path("publicKey").path("credential").path("response")).put("attestationObject", "_wAB");

        assertThat(postRegistration(session, body.toString())).isEqualTo(REJECTED);
        assertThat(stored()).isNull();
    }

    @Test
    void 登録済みのcredentialIdの応答は400で断り上書きしない() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        CredentialRecord before = stored();

        // 同じ認証器（同じ credentialId）で、新しいオプションに対してもう一度送る
        assertThat(register(Response.registration().withFlags(UP | BE))).isEqualTo(REJECTED);

        CredentialRecord after = stored();
        assertThat(after.getPublicKey().getBytes()).isEqualTo(before.getPublicKey().getBytes());
        assertThat(after.isUvInitialized()).isEqualTo(before.isUvInitialized());
    }

    @Test
    void 欠けた項目のある応答は400で断り登録しない() throws Exception {
        for (String missing : new String[] {"attestationObject", "clientDataJSON"}) {
            MockHttpSession session = new MockHttpSession();
            String challenge = registrationOptions(session).path("challenge").asText();
            ObjectNode body = (ObjectNode) json.readTree(authenticator.registration(challenge, Response.registration()));
            ((ObjectNode) body.path("publicKey").path("credential").path("response")).remove(missing);

            assertThat(postRegistration(session, body.toString())).as(missing).isEqualTo(REJECTED);
            assertThat(stored()).isNull();
        }
        MockHttpSession session = new MockHttpSession();
        String challenge = registrationOptions(session).path("challenge").asText();
        ObjectNode body = (ObjectNode) json.readTree(authenticator.registration(challenge, Response.registration()));
        ((ObjectNode) body.path("publicKey").path("credential")).remove("rawId");

        assertThat(postRegistration(session, body.toString())).as("rawId").isEqualTo(REJECTED);
        assertThat(stored()).isNull();
    }

    @Test
    void 登録のchallengeは1回しか使えない() throws Exception {
        MockHttpSession session = new MockHttpSession();
        String challenge = registrationOptions(session).path("challenge").asText();
        assertThat(postRegistration(session, authenticator.registration(challenge, Response.registration()))).isEqualTo(OK);

        SoftwareAuthenticator another = new SoftwareAuthenticator();
        assertThat(postRegistration(session, another.registration(challenge, Response.registration()))).isEqualTo(REJECTED);
        assertThat(credentials.findByCredentialId(new Bytes(another.credentialId()))).isNull();
    }

    @Test
    void 失敗した登録のchallengeは正しい応答でも使えない() throws Exception {
        MockHttpSession session = new MockHttpSession();
        String challenge = registrationOptions(session).path("challenge").asText();
        assertThat(postRegistration(session, authenticator.registration(challenge,
                Response.registration().withOrigin("https://evil.example")))).isEqualTo(REJECTED);

        assertThat(postRegistration(session, authenticator.registration(challenge, Response.registration()))).isEqualTo(REJECTED);
        assertThat(stored()).isNull();
    }

    // --- 認証（WebAuthn Level 3 §7.2） ---

    @Test
    void 正しい応答ならログインでき署名カウンタを更新する() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        long before = stored().getSignatureCount();

        MvcResult result = login(Response.assertion());

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(json.readTree(result.getResponse().getContentAsString()).path("authenticated").asBoolean()).isTrue();
        // 失敗のテストが見る「セッションに認証が無い」の対照：成功ならここに入る（置き場所が変わったら、失敗のテストより先にここが落ちる）
        assertThat(result.getRequest().getSession(false).getAttribute(SECURITY_CONTEXT)).isNotNull();
        assertThat(stored().getSignatureCount()).isGreaterThan(before);
    }

    @Test
    void 登録用のtypeの応答ではログインさせない() throws Exception {
        assertNotLoggedIn(Response.assertion().withType("webauthn.create"));
    }

    @Test
    void 許していないoriginの応答ではログインさせない() throws Exception {
        assertNotLoggedIn(Response.assertion().withOrigin("https://evil.example"));
    }

    @Test
    void 別のRP_IDのハッシュの応答ではログインさせない() throws Exception {
        assertNotLoggedIn(Response.assertion().withRpId("evil.example"));
    }

    @Test
    void UVが立っていない応答でもログインできる() throws Exception {
        // UV は必須にしない（§7.11 Q5）。UP は必須のまま（UPが立っていない応答ではログインさせない）
        assertThat(register(Response.registration().withFlags(UP | BE))).isEqualTo(OK);

        assertThat(login(Response.assertion().withFlags(UP | BE)).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void UPが立っていない応答ではログインさせない() throws Exception {
        assertNotLoggedIn(Response.assertion().withFlags(UV | BE));
    }

    @Test
    void 出していないchallengeの応答ではログインさせない() throws Exception {
        assertNotLoggedIn(Response.assertion().withChallenge("AAAAAAAAAAAAAAAAAAAAAA"));
    }

    @Test
    void 壊れた署名ではログインさせない() throws Exception {
        assertNotLoggedIn(Response.assertion().withBrokenSignature());
    }

    @Test
    void 期限を過ぎたchallengeではログインさせない() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        long before = stored().getSignatureCount();
        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        clock.advance(LIFETIME.plusSeconds(1));

        MvcResult result = postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()));

        assertThat(result.getResponse().getStatus()).isEqualTo(401);
        assertThat(stored().getSignatureCount()).isEqualTo(before);
    }

    @Test
    void 期限ちょうどのchallengeならログインできる() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        clock.advance(LIFETIME);

        MvcResult result = postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()));

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void 認証のchallengeは1回しか使えない() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        assertThat(postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()))
                .getResponse().getStatus()).isEqualTo(200);
        long after = stored().getSignatureCount();

        MvcResult replay = postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()));

        assertThat(replay.getResponse().getStatus()).isEqualTo(401);
        assertThat(stored().getSignatureCount()).isEqualTo(after);
    }

    @Test
    void 失敗した認証のchallengeは正しい応答でも使えない() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        long before = stored().getSignatureCount();
        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        assertThat(postLogin(session, authenticator.assertion(challenge, userHandle(),
                Response.assertion().withBrokenSignature())).getResponse().getStatus()).isEqualTo(401);

        MvcResult retry = postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()));

        assertThat(retry.getResponse().getStatus()).isEqualTo(401);
        assertThat(stored().getSignatureCount()).isEqualTo(before);
    }

    @Test
    void パスキーでログインするとセッションIDを付け替える() throws Exception {
        // セッション固定攻撃への備え（パスワードのログインと同じ扱い。docs/harness.md §7.13）
        assertThat(register(Response.registration())).isEqualTo(OK);
        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        String before = session.getId();

        assertThat(postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()))
                .getResponse().getStatus()).isEqualTo(200);

        assertThat(session.getId()).isNotEqualTo(before);
    }

    @Test
    void 無効にした利用者は正しいパスキーでもログインさせない() throws Exception {
        // パスワードのログインと同じく、利用者の状態を確かめる（docs/harness.md §7.15）
        assertThat(register(Response.registration())).isEqualTo(OK);
        User user = users.findById(username).orElseThrow();
        user.setEnabled(false);
        users.save(user);
        long before = stored().getSignatureCount();
        MockHttpSession brokenSession = new MockHttpSession();
        String brokenChallenge = authenticationOptions(brokenSession).path("challenge").asText();
        MockHttpServletResponse broken = postLogin(brokenSession, authenticator.assertion(brokenChallenge, userHandle(),
                Response.assertion().withBrokenSignature())).getResponse();

        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        MvcResult result = postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()));

        assertThat(result.getResponse().getStatus()).isEqualTo(401);
        assertThat(session.getAttribute(SECURITY_CONTEXT)).isNull();
        // 応答は壊れた署名のときと同じで、無効かどうかが分からない
        MockHttpServletResponse disabled = result.getResponse();
        assertThat(disabled.getContentAsString()).isEqualTo(broken.getContentAsString());
        assertThat(disabled.getContentType()).isEqualTo(broken.getContentType());
        assertThat(disabled.getHeaderNames()).containsExactlyInAnyOrderElementsOf(broken.getHeaderNames());
        assertThat(disabled.getHeader("WWW-Authenticate")).isEqualTo(broken.getHeader("WWW-Authenticate"));
        // 検証は済んでいるので署名カウンタは進む（同じ応答をもう一度受け付けない）
        assertThat(stored().getSignatureCount()).isGreaterThan(before);
    }

    // --- パスキーを消す（DELETE /webauthn/register/{id}。docs/harness.md §7.17） ---

    @Test
    void 本人は自分のパスキーを消せる() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);

        assertThat(deleteCredential(credentialId(), user(userId), true).getStatus()).isEqualTo(204);
        assertThat(stored()).isNull();
    }

    @Test
    void 他人のパスキーは消せず無いIDと同じ403で答える() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        String otherId = users.save(new User("pk-other-" + UUID.randomUUID(), encoder.encode(UUID.randomUUID().toString()), true)).getUserId();
        registrationOptionsFor(otherId, new MockHttpSession());   // 他人にもパスキーの利用者（user_entities）がある状態にする
        // 前提：他人の行がある（無ければ「利用者が無いので断る」に落ち、持ち主と比べる確かめを通らない）
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM user_entities WHERE name = ?", Integer.class, otherId)).isEqualTo(1);

        MockHttpServletResponse others = deleteCredential(credentialId(), user(otherId), true);
        MockHttpServletResponse missing = deleteCredential(new Bytes(new SoftwareAuthenticator().credentialId()).toBase64UrlString(), user(otherId), true);

        assertThat(others.getStatus()).isEqualTo(403);
        assertThat(stored()).isNotNull();
        // 他人のパスキーがあるかどうかが、応答で分からない
        assertThat(missing.getStatus()).isEqualTo(others.getStatus());
        assertThat(missing.getContentAsString()).isEqualTo(others.getContentAsString());
        assertThat(missing.getContentType()).isEqualTo(others.getContentType());
        assertThat(missing.getHeaderNames()).containsExactlyInAnyOrderElementsOf(others.getHeaderNames());
    }

    @Test
    void ログインしていなければ消せない() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);

        assertThat(deleteCredential(credentialId(), null, true).getStatus()).isEqualTo(403);
        assertThat(stored()).isNotNull();
    }

    @Test
    void CSRFトークンが無ければ本人でも消せない() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);

        assertThat(deleteCredential(credentialId(), user(userId), false).getStatus()).isEqualTo(403);
        assertThat(stored()).isNotNull();
    }

    private String credentialId() {
        return new Bytes(authenticator.credentialId()).toBase64UrlString();
    }

    private MockHttpServletResponse deleteCredential(String id, RequestPostProcessor principal, boolean withCsrf) throws Exception {
        MockHttpServletRequestBuilder request = delete("/webauthn/register/" + id);
        if (withCsrf) {
            request = request.with(csrf());
        }
        if (principal != null) {
            request = request.with(principal);
        }
        return mvc.perform(request).andReturn().getResponse();
    }

    // --- 内部 ID（docs/harness.md §7.14・Q4） ---

    @Test
    void 登録のオプションの利用者の名前は利用者名で保存する名前は内部ID() throws Exception {
        JsonNode user = registrationOptions(new MockHttpSession()).path("user");

        // 端末のパスキーの一覧に出る名前は利用者名（D4）。user.id（user handle）は保存したものと同じ
        assertThat(user.path("name").asText()).isEqualTo(username);
        assertThat(user.path("displayName").asText()).isEqualTo(username);
        assertThat(jdbc.queryForObject("SELECT name FROM user_entities WHERE id = ?", String.class,
                user.path("id").asText())).isEqualTo(userId);
    }

    @Test
    void 利用者名を変えても登録済みのパスキーでログインでき名前は内部IDのまま() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        jdbc.update("UPDATE users SET username = ? WHERE username = ?", username + "-renamed", username);

        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        assertThat(postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()))
                .getResponse().getStatus()).isEqualTo(200);
        assertThat(((org.springframework.security.core.context.SecurityContext) session.getAttribute(SECURITY_CONTEXT))
                .getAuthentication().getName()).isEqualTo(userId);
    }

    // --- 登録の前の再認証（docs/harness.md §7.13・Q1） ---

    @Test
    void パスキーでログインした直後は入れ直さずに次のパスキーを登録できる() throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        assertThat(postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()))
                .getResponse().getStatus()).isEqualTo(200);

        // with(user(...)) を付けず、ログインで作られたセッションだけで呼ぶ
        assertThat(mvc.perform(post("/webauthn/register/options").session(session).with(csrf()))
                .andReturn().getResponse().getStatus()).isEqualTo(200);
        clock.advance(RecentAuthentication.WINDOW.plusMillis(1));
        assertThat(mvc.perform(post("/webauthn/register/options").session(session).with(csrf()))
                .andReturn().getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void パスキーでログインしたセッションでも5分を過ぎたらパスワードを入れ直せば登録できる() throws Exception {
        String password = UUID.randomUUID().toString();
        User user = users.findById(username).orElseThrow();
        user.setPassword(encoder.encode(password));
        users.save(user);
        assertThat(register(Response.registration())).isEqualTo(OK);
        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        assertThat(postLogin(session, authenticator.assertion(challenge, userHandle(), Response.assertion()))
                .getResponse().getStatus()).isEqualTo(200);
        clock.advance(RecentAuthentication.WINDOW.plusMinutes(1));

        assertThat(mvc.perform(post("/reauthenticate").session(session).with(csrf()).param("password", password))
                .andReturn().getResponse().getRedirectedUrl()).isEqualTo("/?reauthenticated");
        assertThat(mvc.perform(post("/webauthn/register/options").session(session).with(csrf()))
                .andReturn().getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void オプションを受け取った後に直近でなくなってもchallengeの期限内なら登録できる() throws Exception {
        // 確かめるのはオプションの窓口だけ（登録の本体は challenge の期限と1回限りで守る）
        MockHttpSession session = new MockHttpSession();
        String challenge = registrationOptions(session).path("challenge").asText();
        clock.advance(RecentAuthentication.WINDOW.minusSeconds(1));
        session.removeAttribute(RecentAuthentication.ATTRIBUTE);

        assertThat(postRegistration(session, authenticator.registration(challenge, Response.registration()))).isEqualTo(OK);
    }

    // --- 道具 ---

    private void assertNotRegistered(Response response) throws Exception {
        assertThat(register(response)).isEqualTo(REJECTED);
        assertThat(stored()).isNull();
    }

    private void assertNotLoggedIn(Response response) throws Exception {
        assertThat(register(Response.registration())).isEqualTo(OK);
        long before = stored().getSignatureCount();

        MvcResult result = login(response);

        assertThat(result.getResponse().getStatus()).isEqualTo(401);
        assertThat(result.getRequest().getSession(false) == null
                || result.getRequest().getSession(false).getAttribute(SECURITY_CONTEXT) == null).isTrue();
        assertThat(stored().getSignatureCount()).isEqualTo(before);
    }

    private int register(Response response) throws Exception {
        MockHttpSession session = new MockHttpSession();
        String challenge = registrationOptions(session).path("challenge").asText();
        return postRegistration(session, authenticator.registration(challenge, response));
    }

    private MvcResult login(Response response) throws Exception {
        MockHttpSession session = new MockHttpSession();
        String challenge = authenticationOptions(session).path("challenge").asText();
        return postLogin(session, authenticator.assertion(challenge, userHandle(), response));
    }

    private JsonNode registrationOptions(MockHttpSession session) throws Exception {
        return registrationOptionsFor(userId, session);
    }

    private JsonNode registrationOptionsFor(String id, MockHttpSession session) throws Exception {
        RecentAuthentication.record(session, clock);  // 直近にログインした扱い（再認証は ReauthenticationTest で確かめる）
        return json.readTree(mvc.perform(post("/webauthn/register/options").session(session).with(csrf()).with(user(id)))
                .andReturn().getResponse().getContentAsString());
    }

    private JsonNode authenticationOptions(MockHttpSession session) throws Exception {
        return json.readTree(mvc.perform(post("/webauthn/authenticate/options").session(session).with(csrf()))
                .andReturn().getResponse().getContentAsString());
    }

    /**
     * 登録の応答の状態コード。検証で落ちた例外は握りつぶさない（握ると、本番で 500 になる失敗もテストでは「登録しなかった」で通ってしまう＝§7.18）。
     */
    private int postRegistration(MockHttpSession session, String body) throws Exception {
        return postRegistrationResult(session, body).getResponse().getStatus();
    }

    private MvcResult postRegistrationResult(MockHttpSession session, String body) throws Exception {
        return mvc.perform(post("/webauthn/register").session(session).with(csrf()).with(user(userId))
                .contentType(MediaType.APPLICATION_JSON).content(body)).andReturn();
    }

    private MvcResult postLogin(MockHttpSession session, String body) throws Exception {
        return mvc.perform(post("/login/webauthn").session(session).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content(body)).andReturn();
    }

    private CredentialRecord stored() {
        return credentials.findByCredentialId(new Bytes(authenticator.credentialId()));
    }

    private String userHandle() {
        CredentialRecord record = stored();
        return record == null ? null : record.getUserEntityUserId().toBase64UrlString();
    }
}
