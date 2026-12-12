package com.example.authserver.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * issuer を localhost 以外にしても、パスキーの RP ID がそのホストになる（定数の localhost に戻すと落ちる。docs/harness.md §7.10）。
 */
@SpringBootTest(properties = "app.issuer=https://auth.example.test")
@AutoConfigureMockMvc
class WebAuthnRelyingPartyIssuerTest {

    @Autowired
    MockMvc mvc;

    @Test
    void RP_IDは設定したissuerのホストに従う() throws Exception {
        String body = mvc.perform(post("/webauthn/authenticate/options").with(csrf()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(new ObjectMapper().readTree(body).path("rpId").asText()).isEqualTo("auth.example.test");
    }
}
