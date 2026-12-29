package com.example.authserver.web;

import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;

import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.doThrow;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;

/**
 * 「しないこと」：DB が落ちていてパスワードを確かめられなかった送信は、失敗に数えない（docs/deploy.md §11。reviewer の指摘 Y1＝2周目）。
 * 数えると、障害が直った後に、同じ送り元・同じ利用者名の人がまとめて締め出される。
 */
@SpringBootTest(properties = {"app.login.max-failures-per-user-and-client=2", "app.login.max-failures-per-client=2",
        "app.login.max-failures-per-user=2"})
@AutoConfigureMockMvc
class LoginOutageTest {

    private static final String PASSWORD = "Mountain-Lantern-42";

    @Autowired
    MockMvc mvc;

    @MockitoSpyBean
    UserRepository users;

    @Autowired
    PasswordEncoder encoder;

    @Test
    void 確かめられなかった送信は数えず_障害が直ればログインできる() throws Exception {
        users.save(new User("kate", encoder.encode(PASSWORD), true));
        doThrow(new DataAccessResourceFailureException("database is down")).when(users).findById("kate");
        for (int i = 0; i < 3; i++) {
            mvc.perform(post("/login").with(csrf()).param("username", "kate").param("password", PASSWORD))
                    .andExpect(redirectedUrl("/login?error")).andExpect(unauthenticated());
        }
        reset(users);
        mvc.perform(post("/login").with(csrf()).param("username", "kate").param("password", PASSWORD)).andExpect(authenticated());
    }
}
