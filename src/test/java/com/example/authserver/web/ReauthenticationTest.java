package com.example.authserver.web;

import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;
import com.example.authserver.web.PasskeyVerificationTest.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.RememberMeAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Duration;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * パスキーを登録する前の本人確認（docs/harness.md §7.13・Q1 案A）。直近5分以内にログイン（またはパスワードを入れ直し）していれば
 * 登録のオプションを出し、そうでなければ 403 で入れ直しを求める。席を離れた隙や盗まれたセッションでの登録を防ぐ。
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(PasskeyVerificationTest.Clocks.class)
class ReauthenticationTest {

    private static final Duration WINDOW = RecentAuthentication.WINDOW;

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Autowired
    PasswordEncoder encoder;

    @Autowired
    MutableClock clock;

    private String username;
    private String password;

    @BeforeEach
    void setUp() {
        username = "re-" + UUID.randomUUID();
        password = UUID.randomUUID().toString();
        users.save(new User(username, encoder.encode(password), true));
    }

    // --- 直近のログイン ---

    @Test
    void パスワードでログインした直後は入れ直さずに登録のオプションを受け取れる() throws Exception {
        MockHttpSession session = loginWithPassword();

        assertThat(registrationOptions(session)).isEqualTo(200);
    }

    @Test
    void ログインからちょうど5分なら受け取れ_それを過ぎたら入れ直しを求める() throws Exception {
        MockHttpSession session = loginWithPassword();
        clock.advance(WINDOW);
        assertThat(registrationOptions(session)).isEqualTo(200);

        clock.advance(Duration.ofMillis(1));
        mvc.perform(post("/webauthn/register/options").session(session).with(csrf()))
                .andExpect(status().isForbidden())
                .andExpect(content().json("{\"error\":\"reauthentication_required\",\"reauthenticate\":\"/reauthenticate\"}"));
    }

    @Test
    void ログインの記録が無いセッションでは登録のオプションを出さない() throws Exception {
        // 認証済みでも、このセッションでいつ本人確認したか分からないもの（盗まれたセッションの代わり）
        assertThat(mvc.perform(post("/webauthn/register/options").with(csrf()).with(user(username)))
                .andReturn().getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void ログインしていなければ登録のオプションを出さない() throws Exception {
        assertThat(mvc.perform(post("/webauthn/register/options").with(csrf()))
                .andReturn().getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void 記録の時刻が未来なら直近とみなさない() {
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(RecentAuthentication.ATTRIBUTE, clock.millis() + 1);

        assertThat(RecentAuthentication.isRecent(session, clock)).isFalse();
        assertThat(RecentAuthentication.isRecent(null, clock)).isFalse();
    }

    // --- パスワードの入れ直し ---

    @Test
    void パスワードを入れ直せば5分を過ぎたセッションでも登録のオプションを受け取れる() throws Exception {
        MockHttpSession session = loginWithPassword();
        clock.advance(WINDOW.plusMinutes(1));
        assertThat(registrationOptions(session)).isEqualTo(403);

        mvc.perform(post("/reauthenticate").session(session).with(csrf()).param("password", password))
                .andExpect(redirectedUrl("/?reauthenticated"));

        assertThat(registrationOptions(session)).isEqualTo(200);
    }

    @Test
    void 違うパスワードでは入れ直しにならない() throws Exception {
        MockHttpSession session = loginWithPassword();
        clock.advance(WINDOW.plusMinutes(1));

        mvc.perform(post("/reauthenticate").session(session).with(csrf()).param("password", "wrong-" + password))
                .andExpect(redirectedUrl("/reauthenticate?error"));

        assertThat(registrationOptions(session)).isEqualTo(403);
    }

    @Test
    void 入れ直しで確かめるのはログイン中の利用者のパスワードだけ() throws Exception {
        String other = "re-" + UUID.randomUUID();
        String otherPassword = UUID.randomUUID().toString();
        users.save(new User(other, encoder.encode(otherPassword), true));
        MockHttpSession session = loginWithPassword();
        clock.advance(WINDOW.plusMinutes(1));

        // 利用者名を送っても使わない
        mvc.perform(post("/reauthenticate").session(session).with(csrf())
                        .param("username", other).param("password", otherPassword))
                .andExpect(redirectedUrl("/reauthenticate?error"));

        assertThat(registrationOptions(session)).isEqualTo(403);
    }

    @Test
    void 無効にされた利用者は正しいパスワードでも入れ直しにならない() throws Exception {
        MockHttpSession session = loginWithPassword();
        clock.advance(WINDOW.plusMinutes(1));
        User user = users.findById(username).orElseThrow();
        user.setEnabled(false);
        users.save(user);

        mvc.perform(post("/reauthenticate").session(session).with(csrf()).param("password", password))
                .andExpect(redirectedUrl("/reauthenticate?error"));

        assertThat(registrationOptions(session)).isEqualTo(403);
    }

    @Test
    void パスワードとパスキー以外のログインは直近の本人確認として記録しない() {
        assertThat(RecentAuthenticationRecorder.countsAsRecentAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(username, null, List.of()))).isTrue();
        // remember-me などを足しても、決めるまでは記録しない
        assertThat(RecentAuthenticationRecorder.countsAsRecentAuthentication(
                new RememberMeAuthenticationToken("key", username, List.of(new SimpleGrantedAuthority("ROLE_USER"))))).isFalse();
        assertThat(RecentAuthenticationRecorder.countsAsRecentAuthentication(null)).isFalse();
    }

    @Test
    void 入れ直しはCSRFトークンが無ければ受け付けない() throws Exception {
        MockHttpSession session = loginWithPassword();
        clock.advance(WINDOW.plusMinutes(1));

        mvc.perform(post("/reauthenticate").session(session).param("password", password))
                .andExpect(status().isForbidden());

        assertThat(registrationOptions(session)).isEqualTo(403);
    }

    @Test
    void ログインしていなければ入れ直しの画面はログインへ送る() throws Exception {
        mvc.perform(get("/reauthenticate"))
                .andExpect(redirectedUrlPattern("**/login"));
        mvc.perform(post("/reauthenticate").with(csrf()).param("password", password))
                .andExpect(redirectedUrlPattern("**/login"));
    }

    @Test
    void ログイン中なら入れ直しの画面を出す() throws Exception {
        mvc.perform(get("/reauthenticate").session(loginWithPassword()))
                .andExpect(status().isOk());
    }

    // --- 道具 ---

    private MockHttpSession loginWithPassword() throws Exception {
        MockHttpSession session = new MockHttpSession();
        mvc.perform(post("/login").session(session).with(csrf()).param("username", username).param("password", password))
                .andExpect(redirectedUrl("/"));
        return session;
    }

    private int registrationOptions(MockHttpSession session) throws Exception {
        return mvc.perform(post("/webauthn/register/options").session(session).with(csrf()))
                .andReturn().getResponse().getStatus();
    }
}
