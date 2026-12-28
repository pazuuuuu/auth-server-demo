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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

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
    void 手元のテスト用RPの戻り先を登録している() {
        // test-rp/ が使う redirect_uri とログアウト後の戻り先（docs/test-rp.md）
        RegisteredClient client = repository.findByClientId("oidc-client");

        // redirect_uri は 127.0.0.1:8080 の登録でポートを問わずに通る（AuthorizationCodeFlowTest の loopback のテスト）
        assertThat(client.getRedirectUris()).contains("http://127.0.0.1:8080/login/oauth2/code/oidc-client");
        assertThat(client.getPostLogoutRedirectUris()).contains("http://127.0.0.1:9000/");
    }

    @Test
    void ブラウザだけで動くテスト用RPは秘密を持たない公開クライアントでPKCE必須でリフレッシュトークンを出さない() {
        // test-spa/（docs/test-rp.md §5）
        RegisteredClient client = repository.findByClientId("spa-client");

        assertThat(client.getClientSecret()).isNull();
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
        assertThat(client.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.AUTHORIZATION_CODE);
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getClientSettings().isRequireAuthorizationConsent()).isTrue();
        assertThat(client.getRedirectUris()).containsExactly("http://127.0.0.1:9100/callback");
        assertThat(client.getPostLogoutRedirectUris()).containsExactly("http://127.0.0.1:9100/");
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
                "https://auth.example.com/", "https://auth.example.com/tenant", "https://auth.example.com?x=1",
                "https://auth.example.com#f", "https://user@auth.example.com", "ftp://auth.example.com",
                "http://127.0.0.1.evil.example", "http://localhost.evil.example", "ftp://localhost",
                "https://Auth.Example.com", "HTTPS://auth.example.com"}) {
            assertThatThrownBy(() -> AuthorizationServerConfig.requireValidIssuer(bad, true))
                    .as("issuer: %s", bad).isInstanceOf(IllegalStateException.class);
        }
        for (String ok : new String[] {"https://auth.example.com", "https://auth.example.com:8443",
                "http://localhost", "http://127.0.0.1:8080", "http://[::1]:8080"}) {
            AuthorizationServerConfig.requireValidIssuer(ok, true);
        }
    }

    @Test
    void http_loopbackのissuerは許すと決めたプロファイルでだけ通る() {
        for (String loopback : new String[] {"http://localhost", "http://127.0.0.1:8080", "http://[::1]:8080"}) {
            assertThatThrownBy(() -> AuthorizationServerConfig.requireValidIssuer(loopback, false))
                    .as("issuer: %s", loopback).isInstanceOf(IllegalStateException.class);
        }
        AuthorizationServerConfig.requireValidIssuer("https://auth.example.com", false);
    }

    @Test
    void SPAのoriginは設定で渡せて_戻り先がその1つになる() {
        RegisteredClient client = AuthorizationServerConfig.spaClient(null, "https://spa.example.com");

        assertThat(client.getRedirectUris()).containsExactly("https://spa.example.com/callback");
        assertThat(client.getPostLogoutRedirectUris()).containsExactly("https://spa.example.com/");
    }

    @Test
    void SPAのoriginが無いか形が違えば起動しない() {
        for (String bad : new String[] {null, "", "spa.example.com", "http://spa.example.com", "https://spa.example.com/",
                "https://spa.example.com/app", "https://spa.example.com?x=1", "https://user@spa.example.com",
                "https://SPA.example.com", "http://localhost:9100", "http://127.0.0.1.evil.example", "ftp://127.0.0.1"}) {
            assertThatThrownBy(() -> AuthorizationServerConfig.requireValidSpaOrigin(bad))
                    .as("origin: %s", bad).isInstanceOf(IllegalStateException.class)
                    .hasMessageStartingWith("SPA_ORIGIN");
        }
        for (String ok : new String[] {"https://spa.example.com", "https://spa.example.com:8443",
                "http://127.0.0.1:9100", "http://[::1]:9100", AuthorizationServerConfig.DEFAULT_SPA_ORIGIN}) {
            AuthorizationServerConfig.requireValidSpaOrigin(ok);
        }
    }

    @Test
    void 形の違うSPAのoriginでは起動の時点で止まる() {
        assertThatThrownBy(() -> new AuthorizationServerConfig().clientLoader(repository, passwordEncoder,
                "test-only-client-secret-0123456789abcdef", "http://spa.example.com"))
                .isInstanceOf(IllegalStateException.class).hasMessageStartingWith("SPA_ORIGIN");
    }

    @Test
    void issuerを拒むときのメッセージに値を入れない() {
        assertThatThrownBy(() -> AuthorizationServerConfig.requireValidIssuer("https://user:s3cret-pass@auth.example.com", false))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageNotContaining("s3cret-pass").hasMessageNotContaining("auth.example.com");
    }

    @Test
    void issuerのBeanは形を確かめてから設定する() {
        AuthorizationServerConfig config = new AuthorizationServerConfig();
        assertThatThrownBy(() -> config.authorizationServerSettings("http://auth.example.com", true))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> config.authorizationServerSettings("http://localhost", false))
                .isInstanceOf(IllegalStateException.class);
        assertThat(config.authorizationServerSettings("https://auth.example.com", false).getIssuer())
                .isEqualTo("https://auth.example.com");
    }

    @Test
    void 本番の設定はAPP_ISSUERかAPP_BASE_URLを使いhttpを許さない() throws IOException {
        List<String> main = Files.readAllLines(Path.of("src/main/resources/application.properties"), StandardCharsets.UTF_8);
        assertThat(main).contains("app.issuer=${APP_ISSUER:${APP_BASE_URL:}}", "app.issuer-allow-http-loopback=false")
                .filteredOn(line -> line.startsWith("app.issuer-allow-http-loopback")).hasSize(1);
        List<String> dev = Files.readAllLines(Path.of("src/main/resources/application-dev.properties"), StandardCharsets.UTF_8);
        assertThat(dev).contains("app.issuer=${APP_ISSUER:http://localhost:8080}", "app.issuer-allow-http-loopback=true");
    }
}
