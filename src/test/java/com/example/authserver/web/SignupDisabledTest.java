package com.example.authserver.web;

import java.util.UUID;

import com.example.authserver.data.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** 誰でも登録できる画面：登録を受け付けないとき（app.signup.enabled=false）。 */
@SpringBootTest(properties = "app.signup.enabled=false")
@AutoConfigureMockMvc
class SignupDisabledTest {

    private static final String PASSWORD = "Mountain-Lantern-42";

    private static String freshName() {
        return "u-" + UUID.randomUUID().toString().substring(0, 12);
    }

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Test
    void 画面も送信も無くログインの画面にリンクも出さない() throws Exception {
        assertThat(mvc.perform(get("/signup")).andReturn().getResponse().getStatus()).isEqualTo(404);
        String name = freshName();
        int status = mvc.perform(post("/signup").param("username", name).param("password", PASSWORD)
                .param("confirmPassword", PASSWORD).with(csrf())).andReturn().getResponse().getStatus();
        assertThat(status).isEqualTo(404);
        assertThat(users.existsById(name)).isFalse();
        assertThat(mvc.perform(get("/login")).andReturn().getResponse().getContentAsString())
                .doesNotContain("/signup");
    }
}
