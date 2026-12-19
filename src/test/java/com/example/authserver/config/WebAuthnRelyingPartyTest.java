package com.example.authserver.config;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import com.example.authserver.web.RecentAuthentication;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * パスキーの RP ID・origin は発行者（issuer）から作る（docs/harness.md §7.10）。
 */
@SpringBootTest
@AutoConfigureMockMvc
class WebAuthnRelyingPartyTest {

    @Autowired
    MockMvc mvc;

    private final ObjectMapper json = new ObjectMapper();

    @Test
    void issuerのホストをRP_IDにしスキームとホストとポートをoriginにする() {
        assertThat(WebAuthnRelyingParty.fromIssuer("https://auth.example.com"))
                .isEqualTo(new WebAuthnRelyingParty("auth.example.com", "https://auth.example.com"));
        assertThat(WebAuthnRelyingParty.fromIssuer("https://auth.example.com:8443"))
                .isEqualTo(new WebAuthnRelyingParty("auth.example.com", "https://auth.example.com:8443"));
        // 既定のポートはブラウザの origin に出ないので書かない
        assertThat(WebAuthnRelyingParty.fromIssuer("https://auth.example.com:443"))
                .isEqualTo(new WebAuthnRelyingParty("auth.example.com", "https://auth.example.com"));
        assertThat(WebAuthnRelyingParty.fromIssuer("http://127.0.0.1:8080"))
                .isEqualTo(new WebAuthnRelyingParty("127.0.0.1", "http://127.0.0.1:8080"));
        assertThat(WebAuthnRelyingParty.fromIssuer("http://localhost:80"))
                .isEqualTo(new WebAuthnRelyingParty("localhost", "http://localhost"));
        // IP アドレスのホストでも作れるが、ブラウザは RP ID として拒む（起動のときに警告を出す）
        assertThat(WebAuthnRelyingParty.fromIssuer("http://[::1]:8080"))
                .isEqualTo(new WebAuthnRelyingParty("::1", "http://[::1]:8080"));
    }

    @Test
    void IPアドレスのRP_IDを見分ける() {
        assertThat(WebAuthnRelyingParty.fromIssuer("http://127.0.0.1:8080").idIsIpAddress()).isTrue();
        assertThat(WebAuthnRelyingParty.fromIssuer("http://[::1]:8080").idIsIpAddress()).isTrue();
        assertThat(WebAuthnRelyingParty.fromIssuer("http://localhost:8080").idIsIpAddress()).isFalse();
        assertThat(WebAuthnRelyingParty.fromIssuer("https://auth.example.com").idIsIpAddress()).isFalse();
        assertThat(WebAuthnRelyingParty.fromIssuer("https://1.example.com").idIsIpAddress()).isFalse();
    }

    @Test
    void SecurityConfigはRP_IDとoriginを作ったものから渡す() throws IOException {
        // origin を比べることは PasskeyVerificationTest が振る舞いで確かめる。ここでは渡し方を字面で見る（docs/harness.md §7.10・§7.11）
        String source = Files.readString(Path.of("src/main/java/com/example/authserver/config/SecurityConfig.java"), StandardCharsets.UTF_8);
        // RP ID・origin は issuer から作った WebAuthnRelyingParty をそのまま検証の Bean に渡す（docs/harness.md §7.11）
        assertThat(source).contains("WebAuthnRelyingParty.fromIssuer(authorizationServerSettings.getIssuer())",
                        "PasskeyRelyingPartyOperations.create(userEntities, userCredentials, relyingParty,")
                .doesNotContain(".allowedOrigins(", ".rpId(");
    }

    @Test
    void ログインと登録のオプションのRP_IDは設定したissuerのホスト() throws Exception {
        // テストの issuer は http://localhost（src/test/resources/application.properties）
        JsonNode login = json.readTree(mvc.perform(post("/webauthn/authenticate/options").with(csrf()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(login.path("rpId").asText()).isEqualTo("localhost");

        MockHttpSession session = new MockHttpSession();
        RecentAuthentication.record(session, Clock.systemUTC());  // 直近にログインした扱い（docs/harness.md §7.13）
        JsonNode register = json.readTree(mvc.perform(post("/webauthn/register/options").session(session).with(csrf()).with(user("user")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(register.path("rp").path("id").asText()).isEqualTo("localhost");
    }
}
