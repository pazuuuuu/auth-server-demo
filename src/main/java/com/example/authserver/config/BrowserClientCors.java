package com.example.authserver.config;

import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.time.Duration;
import java.util.List;

/**
 * ブラウザだけで動くクライアント（SPA）が JavaScript から呼ぶ窓口にだけ、CORS を許す（docs/test-rp.md §5）。
 *
 * <ul>
 * <li>許す origin は登録した SPA の1つだけ（設定 app.spa-origin・既定は {@link AuthorizationServerConfig#DEFAULT_SPA_ORIGIN}。完全一致。ワイルドカードは使わない）</li>
 * <li>窓口はディスカバリ・トークン・userinfo だけ。認可・ログアウトは画面の遷移なので CORS は要らない。ログイン・同意の画面にも付けない</li>
 * <li>Cookie などの資格情報つきの呼び出しは許さない（allowCredentials=false）。トークンの窓口は client_id と code_verifier、userinfo は
 * Authorization ヘッダーのアクセストークンで受けるので、ログインの Cookie は要らない。許すと、ほかのサイトから利用者のセッションで呼べる窓口が増える</li>
 * </ul>
 */
final class BrowserClientCors {

    /** SPA が呼ぶ窓口（Spring Authorization Server の既定のパス）。 */
    static final List<String> PATHS = List.of(
            "/.well-known/openid-configuration",
            "/oauth2/token",
            "/userinfo");

    private BrowserClientCors() {
    }

    static CorsConfigurationSource source(String spaOrigin) {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(List.of(spaOrigin));
        config.setAllowedMethods(List.of("GET", "POST"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        config.setAllowCredentials(false);
        config.setMaxAge(Duration.ofMinutes(10));
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        for (String path : PATHS) {
            source.registerCorsConfiguration(path, config);
        }
        return source;
    }
}
