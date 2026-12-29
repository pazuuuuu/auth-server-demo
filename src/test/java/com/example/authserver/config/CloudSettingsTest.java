package com.example.authserver.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * クラウドに置くときの設定（docs/deploy.md）が、実際に効くことを確かめる。
 * <ul>
 * <li>SPA_ORIGIN（app.spa-origin）で渡した origin が、SPA のクライアントの戻り先と CORS の両方になる（手元の既定は通らない）</li>
 * <li>FORWARD_HEADERS_STRATEGY=native で、TLS を終端するプロキシが付けた X-Forwarded-Proto を信じ、リダイレクト先が https になる。
 * これが無いとパスキーでログインしても RP に戻らない（docs/test-rp.md §6.1）</li>
 * </ul>
 * 本物の Tomcat を立てる（RemoteIpValve は MockMvc では通らない）。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "app.spa-origin=https://spa.example.com",
        "server.forward-headers-strategy=native",
        // 専用のメモリの DB にする。起動のときに spa-client の戻り先をこの origin で登録し直すので、共有の DB だと、
        // 後で使い回される既定の起動のテスト（PublicClientFlowTest など）の戻り先が合わなくなる（テストの順番しだいで落ちた）
        "spring.datasource.url=jdbc:h2:mem:cloud-settings;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH"})
class CloudSettingsTest {

    private static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    @LocalServerPort
    int port;

    @Autowired
    RegisteredClientRepository repository;

    @Test
    void 設定で渡したSPAのoriginが戻り先になる() {
        RegisteredClient client = repository.findByClientId("spa-client");

        assertThat(client.getRedirectUris()).containsExactly("https://spa.example.com/callback");
        assertThat(client.getPostLogoutRedirectUris()).containsExactly("https://spa.example.com/");
    }

    @Test
    void 設定で渡したSPAのoriginにだけCORSを許す() throws Exception {
        assertThat(preflight("https://spa.example.com").headers().firstValue("Access-Control-Allow-Origin"))
                .contains("https://spa.example.com");
        HttpResponse<Void> local = preflight(AuthorizationServerConfig.DEFAULT_SPA_ORIGIN);
        assertThat(local.headers().firstValue("Access-Control-Allow-Origin")).isEmpty();
        assertThat(local.statusCode()).isEqualTo(403);
    }

    @Test
    void 実際の呼び出しにも設定で渡したSPAのoriginだけが許される() throws Exception {
        // 事前確認（OPTIONS）は2つ目のチェーンが答える。実際の GET は1つ目のチェーン（認可サーバ）が答えるので、別に確かめる
        assertThat(discovery("https://spa.example.com").headers().firstValue("Access-Control-Allow-Origin"))
                .contains("https://spa.example.com");
        assertThat(discovery(AuthorizationServerConfig.DEFAULT_SPA_ORIGIN).headers().firstValue("Access-Control-Allow-Origin"))
                .isEmpty();
    }

    @Test
    void プロキシが付けたhttpsを信じてリダイレクト先をhttpsにする() throws Exception {
        HttpResponse<Void> behindProxy = HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/"))
                .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "auth.example.com").GET().build(),
                HttpResponse.BodyHandlers.discarding());
        assertThat(behindProxy.statusCode()).isEqualTo(302);
        assertThat(behindProxy.headers().firstValue("Location")).hasValueSatisfying(
                location -> assertThat(location).startsWith("https://auth.example.com/"));

        // ヘッダーが無ければ、つながったとおり（http）のまま
        HttpResponse<Void> direct = HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/")).GET().build(),
                HttpResponse.BodyHandlers.discarding());
        assertThat(direct.headers().firstValue("Location")).hasValueSatisfying(
                location -> assertThat(location).startsWith("http://127.0.0.1:" + port + "/"));
    }

    private HttpResponse<Void> discovery(String origin) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/.well-known/openid-configuration"))
                .header("Origin", origin).GET().build(), HttpResponse.BodyHandlers.discarding());
    }

    private HttpResponse<Void> preflight(String origin) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/oauth2/token"))
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
                .header("Origin", origin).header("Access-Control-Request-Method", "POST")
                .header("Access-Control-Request-Headers", "content-type").build(), HttpResponse.BodyHandlers.discarding());
    }
}
