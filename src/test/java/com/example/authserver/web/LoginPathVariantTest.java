package com.example.authserver.web;

import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 本物の Tomcat で、パスの書き方を変えた POST（{@code /%6Cogin}＝デコードすると /login）も、ログインと同じに数えることを確かめる
 * （reviewer の指摘 R2。前の形は、デコード前のパスで照合するフィルタで数えていて、丸ごと飛ばせた。docs/deploy.md §11）。
 * MockMvc はパスをデコードして振り分けないので、本物の Tomcat を立てる。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "app.login.max-failures-per-user-and-client=3", "app.login.max-failures-per-client=100", "app.login.max-failures-per-user=100"})
class LoginPathVariantTest {

    private static final String PASSWORD = "Mountain-Lantern-42";
    private static final Pattern CSRF = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"");

    @LocalServerPort
    int port;

    @Autowired
    UserRepository users;

    @Autowired
    PasswordEncoder encoder;

    private String post(String path, String user, String password) throws Exception {
        HttpClient http = HttpClient.newBuilder().cookieHandler(new CookieManager()).followRedirects(HttpClient.Redirect.NEVER).build();
        String page = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/login")).build(),
                HttpResponse.BodyHandlers.ofString()).body();
        Matcher m = CSRF.matcher(page);
        assertThat(m.find()).as("ログインの画面に CSRF トークン").isTrue();
        String form = "_csrf=" + URLEncoder.encode(m.group(1), StandardCharsets.UTF_8) + "&username=" + user + "&password=" + password;
        HttpResponse<Void> res = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.discarding());
        return res.statusCode() + " " + res.headers().firstValue("Location").orElse("");
    }

    @Test
    void デコードするとloginになるパスも同じに数える() throws Exception {
        users.save(new User("henry", encoder.encode(PASSWORD), true));
        users.save(new User("ivy", encoder.encode(PASSWORD), true));
        // そのパスで本当にログインのフィルタが確かめること（でなければ、下の確かめは何も見ていない）
        assertThat(post("/%6Cogin", "ivy", PASSWORD)).as("書き方を変えたパスでもログインできる")
                .startsWith("302").doesNotContain("error").doesNotContain("locked");
        for (int i = 0; i < 3; i++) {
            assertThat(post("/login", "henry", "wrong-" + i)).endsWith("/login?error");
        }
        assertThat(post("/%6Cogin", "henry", PASSWORD)).endsWith("/login?locked");
    }
}
