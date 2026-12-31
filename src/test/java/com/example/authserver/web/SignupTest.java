package com.example.authserver.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** 誰でも登録できる画面（docs/deploy.md §10）。既定の設定（受け付ける・上限100・1時間に10回）で確かめる。 */
@SpringBootTest
@AutoConfigureMockMvc
class SignupTest {

    private static final String PASSWORD = "Mountain-Lantern-42";
    private static final AtomicInteger NEXT_IP = new AtomicInteger(1);

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Autowired
    PasswordEncoder encoder;

    /** テストごとに別の送り元にする（回数制限の数えはアプリ全体で1つ） */
    private static RequestPostProcessor from(String ip) {
        return (request) -> {
            request.setRemoteAddr(ip);
            return request;
        };
    }

    private static String freshIp() {
        return "198.51.100." + NEXT_IP.getAndIncrement();
    }

    private static String freshName() {
        return "u-" + UUID.randomUUID().toString().substring(0, 12);
    }

    private static MockHttpServletRequestBuilder signup(String username, String password, String confirm) {
        return post("/signup").param("username", username).param("password", password).param("confirmPassword", confirm);
    }

    @Test
    void 登録するとログインの画面へ戻りその利用者名とパスワードでログインできる() throws Exception {
        String name = freshName();
        MvcResult result = mvc.perform(signup(name, PASSWORD, PASSWORD).with(csrf()).with(from(freshIp()))).andReturn();
        assertThat(result.getResponse().getStatus()).isEqualTo(302);
        assertThat(result.getResponse().getRedirectedUrl()).isEqualTo("/login?signedup");
        unauthenticated().match(result); // 登録しただけではログインさせない（docs/deploy.md §10）

        User user = users.findById(name).orElseThrow();
        assertThat(user.isEnabled()).isTrue();
        assertThat(user.getSignedUpAt()).as("登録の画面から作った印").isNotNull();
        assertThat(user.getPassword()).as("平文で置かない").isNotEqualTo(PASSWORD);
        assertThat(encoder.matches(PASSWORD, user.getPassword())).isTrue();
        assertThat(user.getUserId()).hasSize(36).isNotEqualTo(name);

        MvcResult login = mvc.perform(formLogin().user(name).password(PASSWORD)).andReturn();
        assertThat(login.getResponse().getRedirectedUrl()).as("ログインできた").isEqualTo("/");
    }

    @Test
    void 既にある利用者名では登録せず_その利用者のパスワードもIDも変えない() throws Exception {
        String name = freshName();
        String originalHash = encoder.encode("Original-Owner-Pass-1");
        String originalId = users.save(new User(name, originalHash, true)).getUserId();

        MvcResult result = mvc.perform(signup(name, PASSWORD, PASSWORD).with(csrf()).with(from(freshIp()))).andReturn();
        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        assertThat(result.getResponse().getContentAsString()).contains("This username is already taken.");

        User after = users.findById(name).orElseThrow();
        assertThat(after.getPassword()).as("乗っ取りにならない").isEqualTo(originalHash);
        assertThat(after.getUserId()).isEqualTo(originalId);
        assertThat(after.getSignedUpAt()).as("登録の画面から作った印も付けない").isNull();
    }

    @Test
    void 利用者名の形が違えば登録しない() throws Exception {
        String[] bad = {"ab", "a".repeat(33), "Alice", "alice smith", "alice@example", "ａｌｉｃｅ", "",
                UUID.randomUUID().toString()};
        String ip = freshIp();
        for (String name : bad) {
            MvcResult result = mvc.perform(signup(name, PASSWORD, PASSWORD).with(csrf()).with(from(ip))).andReturn();
            assertThat(result.getResponse().getStatus()).as(name).isEqualTo(400);
            assertThat(result.getResponse().getContentAsString()).as(name).contains("Username must be 3 to 32 characters");
            assertThat(users.existsById(name)).as(name).isFalse();
            ip = freshIp();
        }
    }

    @Test
    void パスワードの決まりに合わなければ登録しない() throws Exception {
        String name = freshName();
        String[][] cases = {
                {PASSWORD, PASSWORD + "x", "Passwords do not match."},
                {"short1", "short1", "at least 8"},
                {"password", "password", "too common"},
                {"Qwerty123", "Qwerty123", "too common"},
                {"あ".repeat(25), "あ".repeat(25), "too long"},
                {"my-" + name + "-pw", "my-" + name + "-pw", "cannot contain your username"},
        };
        for (String[] c : cases) {
            MvcResult result = mvc.perform(signup(name, c[0], c[1]).with(csrf()).with(from(freshIp()))).andReturn();
            assertThat(result.getResponse().getStatus()).as(c[2]).isEqualTo(400);
            assertThat(result.getResponse().getContentAsString()).as(c[2]).contains(c[2])
                    .as("断った後に、選び方の案内が出ている").contains("a few unrelated words work well");
            assertThat(users.existsById(name)).as(c[2]).isFalse();
        }
    }

    @Test
    void CSRFトークンが無ければ登録しない() throws Exception {
        String name = freshName();
        MvcResult result = mvc.perform(signup(name, PASSWORD, PASSWORD).with(from(freshIp()))).andReturn();
        assertThat(result.getResponse().getStatus()).isEqualTo(403);
        assertThat(users.existsById(name)).isFalse();
    }

    @Test
    void 同じ送り元からは一時間に十回までで_十一回目は正しい入力でも登録しない_ほかの送り元は登録できる() throws Exception {
        String ip = freshIp();
        for (int i = 0; i < 10; i++) {
            int status = mvc.perform(signup(freshName(), PASSWORD, "mismatch").with(csrf()).with(from(ip)))
                    .andReturn().getResponse().getStatus();
            assertThat(status).as("回数に入る失敗 " + (i + 1)).isEqualTo(400);
        }
        String name = freshName();
        MvcResult limited = mvc.perform(signup(name, PASSWORD, PASSWORD).with(csrf()).with(from(ip))).andReturn();
        assertThat(limited.getResponse().getStatus()).isEqualTo(429);
        assertThat(limited.getResponse().getContentAsString()).contains("Too many attempts");
        assertThat(users.existsById(name)).isFalse();

        MvcResult other = mvc.perform(signup(name, PASSWORD, PASSWORD).with(csrf()).with(from(freshIp()))).andReturn();
        assertThat(other.getResponse().getStatus()).isEqualTo(302);
        assertThat(users.existsById(name)).isTrue();
    }

    @Test
    void 送り元はアプリがヘッダーから読まない_X_Forwarded_Forを変えても同じ送り元として数える() throws Exception {
        String ip = freshIp();
        for (int i = 0; i < 10; i++) {
            mvc.perform(signup(freshName(), PASSWORD, "mismatch").with(csrf()).with(from(ip))
                    .header("X-Forwarded-For", "203.0.113." + i).header("X-Real-IP", "203.0.113." + i)
                    .header("Forwarded", "for=203.0.113." + i));
        }
        String name = freshName();
        MvcResult limited = mvc.perform(signup(name, PASSWORD, PASSWORD).with(csrf()).with(from(ip))
                .header("X-Forwarded-For", "203.0.113.250")).andReturn();
        assertThat(limited.getResponse().getStatus()).as("ヘッダーで送り元を偽れない").isEqualTo(429);
        assertThat(users.existsById(name)).isFalse();
    }

    @Test
    void RPから来て登録してからログインすると元の認可の要求に戻る() throws Exception {
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256")
                .digest("verifier-0123456789-0123456789-0123456789-abcdef".getBytes(StandardCharsets.US_ASCII)));
        MvcResult authorize = mvc.perform(get("/oauth2/authorize").accept(MediaType.TEXT_HTML)
                        .queryParam("response_type", "code").queryParam("client_id", "oidc-client")
                        .queryParam("scope", "openid").queryParam("redirect_uri", "https://oidcdebugger.com/debug")
                        .queryParam("state", "s").queryParam("code_challenge", challenge)
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();
        assertThat(authorize.getResponse().getRedirectedUrl()).endsWith("/login");
        MockHttpSession session = (MockHttpSession) authorize.getRequest().getSession();

        assertThat(mvc.perform(get("/signup").session(session)).andReturn().getResponse().getStatus()).isEqualTo(200);
        String name = freshName();
        MvcResult created = mvc.perform(signup(name, PASSWORD, PASSWORD).session(session).with(csrf()).with(from(freshIp())))
                .andReturn();
        assertThat(created.getResponse().getRedirectedUrl()).isEqualTo("/login?signedup");

        MvcResult login = mvc.perform(post("/login").session(session).with(csrf())
                .param("username", name).param("password", PASSWORD)).andReturn();
        assertThat(login.getResponse().getRedirectedUrl()).as("元の認可の要求へ").contains("/oauth2/authorize?")
                .contains("client_id=oidc-client");
    }

    @Test
    void ログインの画面に登録へのリンクと_登録した後の知らせが出る() throws Exception {
        String page = mvc.perform(get("/login")).andReturn().getResponse().getContentAsString();
        assertThat(page).contains("href=\"/signup\"").doesNotContain("Account created.");
        String after = mvc.perform(get("/login").param("signedup", "")).andReturn().getResponse().getContentAsString();
        assertThat(after).contains("Account created.");
        String form = mvc.perform(get("/signup")).andReturn().getResponse().getContentAsString();
        assertThat(form).contains("name=\"_csrf\"").contains("deleted after about 30 days");
    }
}
