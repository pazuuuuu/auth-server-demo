package com.example.authserver.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * デモ用クライアント（oidc-client）の登録内容（docs/harness.md §3.1 の oauth/*・secret/*）を、実際に DB に入った形で確かめる。
 */
@SpringBootTest
class OidcClientRegistrationTest {

    @Autowired
    RegisteredClientRepository repository;

    @Autowired
    PasswordEncoder passwordEncoder;

    @Autowired
    @Qualifier("clientLoader")
    ApplicationRunner clientLoader;

    @Test
    void PKCE必須でリフレッシュトークンを使い回さない() {
        RegisteredClient client = repository.findByClientId("oidc-client");

        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getTokenSettings().isReuseRefreshTokens()).isFalse();
    }

    @Test
    void シークレットは平文で保存しない() {
        RegisteredClient client = repository.findByClientId("oidc-client");

        assertThat(client.getClientSecret()).doesNotStartWith("{noop}").isNotEqualTo("test-only-client-secret-0123456789abcdef");
        assertThat(passwordEncoder.matches("test-only-client-secret-0123456789abcdef", client.getClientSecret())).isTrue();
    }

    @Test
    void 既にある古い設定のクライアントは同じidのまま上書きする() throws Exception {
        String id = repository.findByClientId("oidc-client").getId();
        repository.save(RegisteredClient.withId(id)
                .clientId("oidc-client")
                .clientSecret("{noop}old")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://example.com/cb")
                .scope("openid")
                .clientSettings(ClientSettings.builder().requireProofKey(false).build())
                .build());

        clientLoader.run(null);

        RegisteredClient client = repository.findByClientId("oidc-client");
        assertThat(client.getId()).isEqualTo(id);
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getTokenSettings().isReuseRefreshTokens()).isFalse();
        assertThat(client.getClientSecret()).doesNotStartWith("{noop}");
    }

    @Test
    void 空や短いやテンプレートのままのシークレットでは起動しない() {
        for (String weak : new String[] {null, "", "   ", "short-secret", "change-me", "change-me-change-me-change-me-change-me"}) {
            assertThatThrownBy(() -> AuthorizationServerConfig.requireStrongSecret(weak))
                    .as("weak secret: %s", weak).isInstanceOf(IllegalStateException.class);
        }
        AuthorizationServerConfig.requireStrongSecret("0123456789abcdef0123456789abcdef");
    }

    @Test
    void issuerが無いか形が違えば起動しない() {
        for (String bad : new String[] {null, "", "  ", "auth.example.com", "/issuer", "http://auth.example.com",
                "https://auth.example.com/", "https://auth.example.com?x=1", "https://auth.example.com#f",
                "https://user@auth.example.com", "ftp://auth.example.com", "http://127.0.0.1.evil.example"}) {
            assertThatThrownBy(() -> AuthorizationServerConfig.requireValidIssuer(bad))
                    .as("issuer: %s", bad).isInstanceOf(IllegalStateException.class);
        }
        for (String ok : new String[] {"https://auth.example.com", "https://auth.example.com/tenant", "https://auth.example.com:8443",
                "http://localhost", "http://127.0.0.1:8080", "http://[::1]:8080"}) {
            AuthorizationServerConfig.requireValidIssuer(ok);
        }
    }
}
