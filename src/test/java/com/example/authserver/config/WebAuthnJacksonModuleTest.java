package com.example.authserver.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * パスキーの認証を認可の保存（oauth2_authorization の attributes）に書く JSON の形を固定する（docs/harness.md §7.8）。
 * Spring Security の版を上げて Spring 側の mixin に乗り換えるときは、まず {@link #SAVED} が新しい形でも読めることを確かめる
 * （保存済みの行＝使っている途中の認可コードやリフレッシュトークンが読めなくなるのを防ぐ）。
 */
class WebAuthnJacksonModuleTest {

    /** v0.12 の形で保存した行の見本（user handle は base64url）。 */
    static final String SAVED = "{\"@class\":\"org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication\","
            + "\"principal\":{\"@class\":\"org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity\","
            + "\"name\":\"carol\",\"id\":\"dXNlci1oYW5kbGU\",\"displayName\":\"Carol\"},"
            + "\"authorities\":[\"java.util.Collections$UnmodifiableRandomAccessList\","
            + "[{\"@class\":\"org.springframework.security.core.authority.SimpleGrantedAuthority\",\"authority\":\"ROLE_USER\"}]]}";

    private final ObjectMapper mapper = AuthorizationServerConfig.authorizationObjectMapper();

    @Test
    void 保存済みの形を読み戻すとパスキーの認証になる() throws Exception {
        Authentication read = mapper.readValue(SAVED, Authentication.class);

        assertThat(read).isInstanceOf(WebAuthnAuthentication.class);   // acr がパスキーになる条件（AuthorizationServerConfig#tokenCustomizer）
        assertThat(read.getName()).isEqualTo("carol");
        assertThat(read.isAuthenticated()).isTrue();
        assertThat(AuthorityUtils.authorityListToSet(read.getAuthorities())).containsExactly("ROLE_USER");
        assertThat(((WebAuthnAuthentication) read).getPrincipal().getId().toBase64UrlString()).isEqualTo("dXNlci1oYW5kbGU");
    }

    @Test
    void 書く形は見本と同じで認証の詳細やIPを保存しない() throws Exception {
        WebAuthnAuthentication passkey = new WebAuthnAuthentication(ImmutablePublicKeyCredentialUserEntity.builder()
                .name("carol").id(Bytes.fromBase64("dXNlci1oYW5kbGU")).displayName("Carol").build(),
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("203.0.113.7");
        passkey.setDetails(new WebAuthenticationDetails(request));

        String written = mapper.writerFor(Authentication.class).writeValueAsString(passkey);

        assertThat(written).isEqualTo(SAVED).doesNotContain("203.0.113.7", "details", "sessionId");
    }
}
