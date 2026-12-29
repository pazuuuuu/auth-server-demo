package com.example.authserver.web;

import java.util.UUID;

import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** 誰でも登録できる画面：確かめた後に、別の経路で同じ利用者名が作られたとき。 */
@SpringBootTest
@AutoConfigureMockMvc
class SignupRaceTest {

    private static final String PASSWORD = "Mountain-Lantern-42";

    private static String freshName() {
        return "u-" + UUID.randomUUID().toString().substring(0, 12);
    }

    @Autowired
    MockMvc mvc;

    @MockitoSpyBean
    UserRepository users;

    @Autowired
    PasswordEncoder encoder;

    @Test
    void 追加は上書きにならず既にいる利用者のパスワードを変えない() throws Exception {
        String name = freshName();
        String originalHash = encoder.encode("Original-Owner-Pass-1");
        users.save(new User(name, originalHash, true));
        // 「まだいない」と答えさせて、確かめと追加のあいだに別の経路で作られた場合を再現する
        doReturn(false).when(users).existsById(anyString());

        MvcResult result = mvc.perform(post("/signup").param("username", name).param("password", PASSWORD)
                .param("confirmPassword", PASSWORD).with(csrf())).andReturn();
        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        assertThat(result.getResponse().getContentAsString()).contains("This username is already taken.");
        assertThat(users.findById(name).orElseThrow().getPassword()).as("乗っ取りにならない").isEqualTo(originalHash);
    }
}
