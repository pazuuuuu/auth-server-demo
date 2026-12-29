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
 * 「しないこと」：プロキシの背後でない所（server.forward-headers-strategy=none・CLIENT_IP_HEADER を入れない＝本番の既定と同じ）では、
 * 相手が内部のアドレス（ここではテストがつなぐ 127.0.0.1）でも、利用者が書いた X-Forwarded-For・CF-Connecting-IP を信じない
 * （reviewer の指摘 R1。docs/deploy.md §10.2）。本物の Tomcat を立てる。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.forward-headers-strategy=none", "server.tomcat.remoteip.remote-ip-header=",
        "app.signup.attempts-per-hour=3"})
class SignupWithoutProxyTest {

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

    private int post(String token, int n, String confirm) throws Exception {
        String name = "n-" + UUID.randomUUID().toString().substring(0, 12);
        String form = "_csrf=" + URLEncoder.encode(token, StandardCharsets.UTF_8) + "&username=" + name
                + "&password=" + PASSWORD + "&confirmPassword=" + confirm;
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/signup"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("X-Forwarded-For", "203.0.113." + n).header("CF-Connecting-IP", "198.51.100." + n)
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    @Test
    void プロキシの背後でなければ利用者が書いた送り元のヘッダーを信じない() throws Exception {
        String token = csrf();
        for (int i = 0; i < 3; i++) {
            assertThat(post(token, i, "mismatch")).as("失敗 " + (i + 1)).isEqualTo(400);
        }
        assertThat(post(token, 9, PASSWORD)).as("ヘッダーを変えても、つないできた相手で数える").isEqualTo(429);
    }
}
