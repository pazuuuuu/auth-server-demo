package com.example.authserver.web;

import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 本物の Tomcat で、Render と同じ「Cloudflare → Render のプロキシ → アプリ」の形の送り元の数え方を確かめる（docs/deploy.md §10.2）。
 * Render では X-Forwarded-For の右端が Cloudflare の中継のアドレスになり、中継は要求ごとに変わる。送り元は Cloudflare が入れる
 * CF-Connecting-IP から取る（render.yaml の CLIENT_IP_HEADER。テストの properties は本番のものを読まないので、Tomcat の設定を直に渡す）。
 * Tomcat は信じるプロキシ（内部のアドレス。ここではテストがつなぐ 127.0.0.1）から来た要求でだけ、このヘッダーを読む。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.forward-headers-strategy=native", "server.tomcat.remoteip.remote-ip-header=CF-Connecting-IP",
        "app.signup.attempts-per-hour=3"})
class SignupBehindCloudflareTest {

    private static final String PASSWORD = "Mountain-Lantern-42";
    private static final Pattern CSRF = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"");

    @LocalServerPort
    int port;

    private final HttpClient http = HttpClient.newBuilder().cookieHandler(new CookieManager())
            .followRedirects(HttpClient.Redirect.NEVER).build();

    private String csrf() throws Exception {
        String page = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/signup")).build(),
                HttpResponse.BodyHandlers.ofString()).body();
        Matcher m = CSRF.matcher(page);
        assertThat(m.find()).as("登録の画面に CSRF トークン").isTrue();
        return m.group(1);
    }

    /** Cloudflare の中継（edge）は要求ごとに変わる：X-Forwarded-For の右端を毎回変えて送る。 */
    private int post(String token, String clientIp, String edge, String confirm) throws Exception {
        String name = "c-" + UUID.randomUUID().toString().substring(0, 12);
        String form = "_csrf=" + URLEncoder.encode(token, StandardCharsets.UTF_8) + "&username=" + name
                + "&password=" + PASSWORD + "&confirmPassword=" + confirm;
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/signup"))
                .header("Content-Type", "application/x-www-form-urlencoded").header("CF-Connecting-IP", clientIp)
                .header("X-Forwarded-For", "203.0.113.200, " + edge)
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    @Test
    void 中継が変わってもCloudflareが入れた利用者のアドレスで数える() throws Exception {
        String token = csrf();
        for (int i = 0; i < 3; i++) {
            assertThat(post(token, "198.51.100.77", "192.0.2." + i, "mismatch")).as("失敗 " + (i + 1)).isEqualTo(400);
        }
        assertThat(post(token, "198.51.100.77", "192.0.2.9", PASSWORD)).as("中継が変わっても同じ利用者").isEqualTo(429);
        assertThat(post(token, "198.51.100.78", "192.0.2.0", PASSWORD)).as("同じ中継でも別の利用者").isEqualTo(302);
    }
}
