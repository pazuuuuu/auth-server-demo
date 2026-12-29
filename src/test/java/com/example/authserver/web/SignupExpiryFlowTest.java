package com.example.authserver.web;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;

import com.example.authserver.service.SignupExpiryService;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;

/**
 * 画面から登録した利用者が、30日たつと消えてログインできなくなり、同じ利用者名で登録し直すと内部 ID（`sub`）が新しくなる
 * （docs/deploy.md §12・docs/adr/0001-public-signup.md）。自分の H2 を使う（共有の DB の行を消さない）。
 */
@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:signup-expiry-flow;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH")
@AutoConfigureMockMvc
@DirtiesContext
class SignupExpiryFlowTest {

    private static final String PASSWORD = "Mountain-Lantern-42";

    @Autowired
    MockMvc mvc;

    @Autowired
    SignupExpiryService expiry;

    @Autowired
    JdbcTemplate jdbc;

    @Test
    void 三十日たつと消えてログインできず_登録し直すと内部IDは新しい() throws Exception {
        signup("lena");
        String first = idOf("lena");
        login("lena").andExpect(authenticated());
        assertThat(expiry.deleteExpired()).as("30日たっていない").isZero();
        login("lena").andExpect(authenticated());

        jdbc.update("UPDATE users SET signed_up_at = ? WHERE username = ?", Timestamp.from(Instant.now().minus(Duration.ofDays(31))), "lena");
        assertThat(expiry.deleteExpired()).isOne();
        login("lena").andExpect(unauthenticated()).andExpect(redirectedUrl("/login?error"));

        signup("lena");
        assertThat(idOf("lena")).as("sub を使い回さない").isNotEqualTo(first);
        login("lena").andExpect(authenticated());
    }

    private void signup(String name) throws Exception {
        mvc.perform(post("/signup").with(csrf()).param("username", name).param("password", PASSWORD).param("confirmPassword", PASSWORD))
                .andExpect(redirectedUrl("/login?signedup"));
    }

    private org.springframework.test.web.servlet.ResultActions login(String name) throws Exception {
        return mvc.perform(post("/login").with(csrf()).param("username", name).param("password", PASSWORD));
    }

    private String idOf(String name) {
        return jdbc.queryForObject("SELECT id FROM users WHERE username = ?", String.class, name);
    }
}
