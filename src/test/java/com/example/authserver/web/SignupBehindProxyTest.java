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
 * 本物の Tomcat で、プロキシの背後（server.forward-headers-strategy=native＝Render と同じ）の送り元の数え方を確かめる（docs/deploy.md §10.1）。
 * Tomcat は X-Forwarded-For の右から、信じるプロキシ（内部のアドレス。ここではテストがつなぐ 127.0.0.1）でない最初のアドレスを送り元にする。
 * 利用者が左に偽のアドレスを足しても、プロキシが右に足した本当のアドレスで数える。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.forward-headers-strategy=native", "app.signup.attempts-per-hour=3"})
class SignupBehindProxyTest {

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

    private int post(String token, String forwardedFor, String confirm) throws Exception {
        String name = "p-" + UUID.randomUUID().toString().substring(0, 12);
        String form = "_csrf=" + URLEncoder.encode(token, StandardCharsets.UTF_8) + "&username=" + name
                + "&password=" + PASSWORD + "&confirmPassword=" + confirm;
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/signup"))
                .header("Content-Type", "application/x-www-form-urlencoded").header("X-Forwarded-For", forwardedFor)
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    @Test
    void 左に足した偽のアドレスは数えに使われず_プロキシが右に足したアドレスで数える() throws Exception {
        String token = csrf();
        for (int i = 0; i < 3; i++) {
            assertThat(post(token, "203.0.113." + i + ", 198.51.100.77", "mismatch")).as("失敗 " + (i + 1)).isEqualTo(400);
        }
        assertThat(post(token, "203.0.113.99, 198.51.100.77", PASSWORD)).as("左を変えても同じ送り元").isEqualTo(429);
        assertThat(post(token, "203.0.113.98, 198.51.100.77, 10.0.0.5", PASSWORD))
                .as("右端の内部のプロキシは飛ばし、その左の本物で数える").isEqualTo(429);
        assertThat(post(token, "198.51.100.78", PASSWORD)).as("右端が違えば別の送り元").isEqualTo(302);
    }
}
