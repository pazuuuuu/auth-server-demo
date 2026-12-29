package com.example.authserver.web;

import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;

/**
 * パスワードのログインの失敗の回数の制限（docs/deploy.md §11）。組＝3・送り元＝5・利用者名＝7 に小さくして確かめる。
 * 数えはメモリに持つので、テストごとに文脈を作り直す。
 */
@SpringBootTest(properties = {"app.login.max-failures-per-user-and-client=3", "app.login.max-failures-per-client=5",
        "app.login.max-failures-per-user=7"})
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class LoginRateLimitTest {

    private static final String PASSWORD = "Mountain-Lantern-42";

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Autowired
    PasswordEncoder encoder;

    @BeforeEach
    void setUp() {
        users.save(new User("frank", encoder.encode(PASSWORD), true));
        users.save(new User("grace", encoder.encode(PASSWORD), true));
    }

    private static MockHttpServletRequestBuilder login(String user, String password, String client) {
        return post("/login").with(csrf()).with((r) -> {
            r.setRemoteAddr(client);
            return r;
        }).param("username", user).param("password", password)
                // アプリはヘッダーを自分では読まない：毎回変えても同じ送り元
                .header("X-Forwarded-For", "203.0.113." + (int) (Math.random() * 250))
                .header("CF-Connecting-IP", "198.51.100." + (int) (Math.random() * 250));
    }

    private void fail(String user, String client, int times) throws Exception {
        for (int i = 0; i < times; i++) {
            mvc.perform(login(user, "wrong-" + i, client)).andExpect(redirectedUrl("/login?error")).andExpect(unauthenticated());
        }
    }

    @Test
    void 同じ送り元から同じ利用者で失敗を重ねると正しいパスワードでも断る() throws Exception {
        fail("frank", "192.0.2.1", 3);
        mvc.perform(login("frank", PASSWORD, "192.0.2.1")).andExpect(redirectedUrl("/login?locked")).andExpect(unauthenticated());
        // 断った送信は数えない：数えていれば、送り元の数（上限5）も超えて、同じ送り元のほかの利用者まで止まる
        for (int i = 0; i < 5; i++) {
            mvc.perform(login("frank", "wrong", "192.0.2.1")).andExpect(redirectedUrl("/login?locked"));
        }
        // ほかの送り元の本人・同じ送り元のほかの利用者は止めない
        mvc.perform(login("frank", PASSWORD, "192.0.2.2")).andExpect(authenticated());
        mvc.perform(login("grace", PASSWORD, "192.0.2.1")).andExpect(authenticated());
    }

    @Test
    void 上限の手前で成功すれば組の数は戻る() throws Exception {
        fail("frank", "192.0.2.1", 2);
        mvc.perform(login("frank", PASSWORD, "192.0.2.1")).andExpect(authenticated());
        fail("frank", "192.0.2.1", 2);
        mvc.perform(login("frank", PASSWORD, "192.0.2.1")).andExpect(authenticated());
    }

    @Test
    void 同じ送り元から利用者名を変えて当て続けても止める() throws Exception {
        for (int i = 0; i < 5; i++) {
            fail("nobody-" + i, "192.0.2.1", 1);
        }
        mvc.perform(login("grace", PASSWORD, "192.0.2.1")).andExpect(redirectedUrl("/login?locked")).andExpect(unauthenticated());
        mvc.perform(login("grace", PASSWORD, "192.0.2.9")).andExpect(authenticated());
    }

    @Test
    void 送り元を変えて1人を狙っても止める() throws Exception {
        for (int i = 0; i < 7; i++) {
            fail("frank", "192.0.2." + (10 + i), 1);
        }
        mvc.perform(login("frank", PASSWORD, "192.0.2.99")).andExpect(redirectedUrl("/login?locked")).andExpect(unauthenticated());
    }

    @Test
    void いない利用者名でも断り方は同じ() throws Exception {
        fail("nobody", "192.0.2.1", 3);
        mvc.perform(login("nobody", PASSWORD, "192.0.2.1")).andExpect(redirectedUrl("/login?locked"));
    }

    @Test
    void 利用者名の前後の空白を変えても同じ利用者として数える() throws Exception {
        // ログインのフィルタは前後の空白を落としてから確かめる。数えも落とした後の名前で（reviewer の指摘 R1）
        fail(" frank", "192.0.2.1", 1);
        fail("frank\t", "192.0.2.1", 1);
        fail("frank ", "192.0.2.1", 1);
        mvc.perform(login("frank", PASSWORD, "192.0.2.1")).andExpect(redirectedUrl("/login?locked")).andExpect(unauthenticated());
    }

    @Test
    void 入れ直しの画面の失敗も数え_ログインの利用者名とは別に数える() throws Exception {
        org.springframework.mock.web.MockHttpSession session = (org.springframework.mock.web.MockHttpSession) mvc
                .perform(login("grace", PASSWORD, "192.0.2.3")).andExpect(authenticated()).andReturn().getRequest().getSession();
        for (int i = 0; i < 3; i++) {
            mvc.perform(reauth(session, "wrong-" + i)).andExpect(redirectedUrl("/reauthenticate?error"));
        }
        mvc.perform(reauth(session, PASSWORD)).andExpect(redirectedUrl("/reauthenticate?locked"));
        // 別の送り元からのログインは止めない（利用者名の単位は別。送り元は共有）
        mvc.perform(login("grace", PASSWORD, "192.0.2.4")).andExpect(authenticated());
    }

    @Test
    void ログインの利用者名に内部IDを入れて失敗させても_入れ直しは締め出されない() throws Exception {
        // 内部 ID は sub として RP から見える。ログインはいない名前も数えるので、同じ表なら他人の入れ直しを締め出せた（reviewer の指摘 R2）
        String id = users.findById("grace").orElseThrow().getUserId();
        for (int i = 0; i < 7; i++) {
            fail("REAUTHENTICATE:" + id, "192.0.2." + (20 + i), 1);
            fail(id, "192.0.2." + (40 + i), 1);
        }
        org.springframework.mock.web.MockHttpSession session = (org.springframework.mock.web.MockHttpSession) mvc
                .perform(login("grace", PASSWORD, "192.0.2.3")).andExpect(authenticated()).andReturn().getRequest().getSession();
        mvc.perform(reauth(session, PASSWORD)).andExpect(redirectedUrl("/?reauthenticated"));
    }

    @Test
    void 入れ直しに成功すれば組の数は戻る() throws Exception {
        org.springframework.mock.web.MockHttpSession session = (org.springframework.mock.web.MockHttpSession) mvc
                .perform(login("grace", PASSWORD, "192.0.2.3")).andExpect(authenticated()).andReturn().getRequest().getSession();
        for (int round = 0; round < 2; round++) {
            for (int i = 0; i < 2; i++) {
                mvc.perform(reauth(session, "wrong-" + i)).andExpect(redirectedUrl("/reauthenticate?error"));
            }
            mvc.perform(reauth(session, PASSWORD)).andExpect(redirectedUrl("/?reauthenticated"));
        }
    }

    private static MockHttpServletRequestBuilder reauth(org.springframework.mock.web.MockHttpSession session, String password) {
        return post("/reauthenticate").session(session).with(csrf()).with((r) -> {
            r.setRemoteAddr("192.0.2.3");
            return r;
        }).param("password", password);
    }

    @Test
    void 断ったことをログインの画面に出す() throws Exception {
        mvc.perform(get("/login?locked")).andExpect(content().string(
                org.hamcrest.Matchers.containsString("Too many failed sign-in attempts. Please try again later.")));
    }
}
