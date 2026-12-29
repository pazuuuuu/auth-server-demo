package com.example.authserver.web;

import java.util.UUID;

import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** 誰でも登録できる画面：全体の上限（docs/deploy.md §10）。 */
@SpringBootTest(properties = "app.signup.max-users=2")
@AutoConfigureMockMvc
class SignupCapTest {

    private static final String PASSWORD = "Mountain-Lantern-42";

    private static String freshName() {
        return "u-" + UUID.randomUUID().toString().substring(0, 12);
    }

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    PasswordEncoder encoder;

    @BeforeEach
    void 登録の画面から作った利用者を空にする() {
        jdbc.update("DELETE FROM users WHERE signed_up_at IS NOT NULL");
    }

    @Test
    void 登録の画面から作った利用者が上限に達したら登録しない_ほかの経路の利用者は数えない() throws Exception {
        users.save(new User(freshName(), encoder.encode("Not-Counted-Pass-1"), true));
        for (int i = 0; i < 2; i++) {
            int status = mvc.perform(post("/signup").param("username", freshName()).param("password", PASSWORD)
                    .param("confirmPassword", PASSWORD).with(csrf())).andReturn().getResponse().getStatus();
            assertThat(status).as("上限まで " + (i + 1)).isEqualTo(302);
        }
        String name = freshName();
        MvcResult closed = mvc.perform(post("/signup").param("username", name).param("password", PASSWORD)
                .param("confirmPassword", PASSWORD).with(csrf()).with((r) -> {
                    r.setRemoteAddr("192.0.2.200");
                    return r;
                })).andReturn();
        assertThat(closed.getResponse().getStatus()).isEqualTo(403);
        assertThat(closed.getResponse().getContentAsString()).contains("Sign-up is closed");
        assertThat(users.existsById(name)).isFalse();
    }
}
