package com.example.authserver.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.security.jackson2.SecurityJackson2Modules;
import org.springframework.security.oauth2.server.authorization.jackson2.OAuth2AuthorizationServerJackson2Module;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.UUID;

import com.example.authserver.data.RotatedRefreshTokenRepository;
import com.example.authserver.service.RefreshTokenReuseDetectingAuthorizationService;

import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2AccessTokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.boot.ApplicationRunner;

@Configuration
public class AuthorizationServerConfig {

    private static final Logger log = LoggerFactory.getLogger(AuthorizationServerConfig.class);

    @Bean
    public RegisteredClientRepository registeredClientRepository(JdbcTemplate jdbcTemplate) {
        return new JdbcRegisteredClientRepository(jdbcTemplate);
    }

    /**
     * デモ用クライアントを登録する。既にあれば同じ id のまま設定を上書きする（設定を直したら既存の DB にも効かせる）。
     * シークレットは環境変数 OIDC_CLIENT_SECRET から受け取り（32文字以上でなければ起動しない）、PasswordEncoder で encode して保存する。
     */
    @Bean
    public ApplicationRunner clientLoader(RegisteredClientRepository repository, PasswordEncoder passwordEncoder,
            @Value("${app.oidc-client.secret}") String clientSecret,
            @Value("${app.spa-origin:" + DEFAULT_SPA_ORIGIN + "}") String spaOrigin) {
        requireStrongSecret(clientSecret);
        requireValidSpaOrigin(spaOrigin);
        return args -> {
            String clientId = "oidc-client";
            RegisteredClient existing = repository.findByClientId(clientId);
            String id = existing != null ? existing.getId() : UUID.randomUUID().toString();
            RegisteredClient oidcClient = RegisteredClient.withId(id)
                    .clientId(clientId)
                    .clientSecret(passwordEncoder.encode(clientSecret))
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                    .redirectUri("http://127.0.0.1:8080/login/oauth2/code/oidc-client")
                    .redirectUri("https://oidcdebugger.com/debug")
                    .postLogoutRedirectUri("http://127.0.0.1:8080/")
                    // 手元のテスト用 RP（test-rp/・docs/test-rp.md）のログアウト後の戻り先。こちらは完全一致で照合する。
                    // redirect_uri は上の 127.0.0.1:8080 の登録で通る（loopback の IP はポートを問わない＝RFC 8252 §7.3）
                    .postLogoutRedirectUri("http://127.0.0.1:9000/")
                    .scope(OidcScopes.OPENID)
                    .scope(OidcScopes.PROFILE)
                    .scope("mobile_access")
                    .clientSettings(ClientSettings.builder()
                            .requireAuthorizationConsent(true)
                            .requireProofKey(true)          // 機密クライアントも PKCE 必須（RFC 9700 §2.1.1）
                            .build())
                    .tokenSettings(TokenSettings.builder()
                            .reuseRefreshTokens(false)      // 使い回さない＝漏えいの検知。見つけたら失効（RFC 9700 §4.14・RefreshTokenReuseDetectingAuthorizationService）
                            .build())
                    .build();
            repository.save(oidcClient);
            repository.save(spaClient(repository.findByClientId(SPA_CLIENT_ID), spaOrigin));
        };
    }

    /** ブラウザだけで動く手元のテスト用 RP（test-spa/・docs/test-rp.md §5）。 */
    static final String SPA_CLIENT_ID = "spa-client";

    /**
     * そのテスト用 RP の origin の既定（手元の Vite）。クラウドに置くときは SPA_ORIGIN（app.spa-origin）で渡す（docs/deploy.md）。
     * redirect_uri・ログアウト後の戻り先・CORS（BrowserClientCors）がこの1つになる。
     */
    static final String DEFAULT_SPA_ORIGIN = "http://127.0.0.1:9100";

    /**
     * 公開クライアント（秘密を持てないブラウザのアプリ）。PKCE が無ければコードを出さず交換もしない（RFC 9700 §2.1.1）。
     * リフレッシュトークンは出さない。守りは2つ：グラントに入れない（OidcClientRegistrationTest）／入れてもトークンを作る側
     * （CustomRefreshTokenGenerator）が公開クライアントには作らない（PublicClientFlowTest）。
     * 期限が切れたら、認可サーバにログインが残っていればパスワードを聞かれずにログインし直せる。
     */
    static RegisteredClient spaClient(RegisteredClient existing, String origin) {
        String id = existing != null ? existing.getId() : UUID.randomUUID().toString();
        return RegisteredClient.withId(id)
                .clientId(SPA_CLIENT_ID)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(origin + "/callback")
                .postLogoutRedirectUri(origin + "/")
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .clientSettings(ClientSettings.builder()
                        .requireAuthorizationConsent(true)
                        .requireProofKey(true)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .reuseRefreshTokens(false)
                        .build())
                .build();
    }

    static final int MIN_CLIENT_SECRET_LENGTH = 32;

    /** 空・短い・テンプレートのままのシークレットでは起動しない（Basic 認証が弱い値で通るのを防ぐ）。 */
    static void requireStrongSecret(String clientSecret) {
        if (clientSecret == null || clientSecret.isBlank() || clientSecret.length() < MIN_CLIENT_SECRET_LENGTH
                || clientSecret.startsWith("change-me")) {
            throw new IllegalStateException("OIDC_CLIENT_SECRET must be set to a random value of at least "
                    + MIN_CLIENT_SECRET_LENGTH + " characters");
        }
    }

    /** 保存は JDBC。リフレッシュトークンの使い回しを見つけたら authorization を丸ごと失効させる（RFC 9700 §4.14.2・docs/harness.md §7.6）。 */
    @Bean
    public OAuth2AuthorizationService authorizationService(JdbcTemplate jdbcTemplate,
            RegisteredClientRepository registeredClientRepository, RotatedRefreshTokenRepository rotatedRefreshTokens,
            PlatformTransactionManager transactionManager) {
        JdbcOAuth2AuthorizationService jdbcStore = new JdbcOAuth2AuthorizationService(jdbcTemplate, registeredClientRepository);
        // 既定の ObjectMapper に、パスキーの認証を読み書きする mixin を足す（WebAuthnJacksonModule）
        ObjectMapper objectMapper = authorizationObjectMapper();
        JdbcOAuth2AuthorizationService.OAuth2AuthorizationRowMapper rowMapper =
                new JdbcOAuth2AuthorizationService.OAuth2AuthorizationRowMapper(registeredClientRepository);
        rowMapper.setObjectMapper(objectMapper);
        JdbcOAuth2AuthorizationService.OAuth2AuthorizationParametersMapper parametersMapper =
                new JdbcOAuth2AuthorizationService.OAuth2AuthorizationParametersMapper();
        parametersMapper.setObjectMapper(objectMapper);
        jdbcStore.setAuthorizationRowMapper(rowMapper);
        jdbcStore.setAuthorizationParametersMapper(parametersMapper);
        return new RefreshTokenReuseDetectingAuthorizationService(
                jdbcStore, rotatedRefreshTokens,
                jdbcTemplate, new TransactionTemplate(transactionManager), Clock.systemUTC());
    }

    /** 認可の保存（attributes 等の JSON）に使う ObjectMapper。Spring の既定に WebAuthnJacksonModule を足したもの。 */
    static ObjectMapper authorizationObjectMapper() {
        ObjectMapper objectMapper = new ObjectMapper();
        ClassLoader classLoader = JdbcOAuth2AuthorizationService.class.getClassLoader();
        objectMapper.registerModules(SecurityJackson2Modules.getModules(classLoader));
        objectMapper.registerModule(new OAuth2AuthorizationServerJackson2Module());
        objectMapper.registerModule(new WebAuthnJacksonModule());
        return objectMapper;
    }

    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService(JdbcTemplate jdbcTemplate,
            RegisteredClientRepository registeredClientRepository) {
        return new JdbcOAuth2AuthorizationConsentService(jdbcTemplate, registeredClientRepository);
    }

    /**
     * 署名鍵。環境変数 JWT_SIGNING_KEY（PKCS#8 の PEM）から読む。旧鍵の公開鍵は JWT_PREVIOUS_PUBLIC_KEYS（任意）。
     * 鍵が無いと起動しない。dev プロファイルとテストだけ app.jwt.allow-ephemeral-key=true で起動ごとの鍵を許す（docs/SLO.md §7）。
     */
    @Bean
    public SigningKeys signingKeys(@Value("${app.jwt.signing-key:}") String signingKey,
            @Value("${app.jwt.previous-public-keys:}") String previousPublicKeys,
            @Value("${app.jwt.allow-ephemeral-key:false}") boolean allowEphemeral) {
        SigningKeys keys = SigningKeys.load(signingKey, previousPublicKeys, allowEphemeral);
        if (signingKey.isBlank()) {
            log.warn("JWT_SIGNING_KEY is not set; using a key generated for this process only (tokens become unverifiable after restart)");
        }
        log.info("JWT signing key id: {}", keys.currentKeyId());
        return keys;
    }

    /** JWKS（/oauth2/jwks）と、userinfo 等でアクセストークンを検証する JwtDecoder が使う鍵の集合（今の鍵＋旧鍵）。 */
    @Bean
    public JWKSource<SecurityContext> jwkSource(SigningKeys signingKeys) {
        return new ImmutableJWKSet<>(signingKeys.publishedSet());
    }

    @Bean
    public OAuth2TokenGenerator<?> tokenGenerator(SigningKeys signingKeys,
            OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer) {
        // 署名は今の鍵だけで行う（旧鍵は検証用に JWKS へ出すだけ）
        JwtGenerator jwtGenerator = new JwtGenerator(new NimbusJwtEncoder(new ImmutableJWKSet<>(signingKeys.signingSet())));
        jwtGenerator.setJwtCustomizer(tokenCustomizer);
        OAuth2AccessTokenGenerator accessTokenGenerator = new OAuth2AccessTokenGenerator();
        com.example.authserver.service.CustomRefreshTokenGenerator refreshTokenGenerator = new com.example.authserver.service.CustomRefreshTokenGenerator();

        return new DelegatingOAuth2TokenGenerator(
                jwtGenerator, accessTokenGenerator, refreshTokenGenerator);
    }

    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer() {
        return (context) -> {
            if (OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue())) {
                if (context.getPrincipal() instanceof WebAuthnAuthentication) {
                    log.debug("ACR: passkey");
                    context.getClaims().claim("acr", SecurityConstants.ACR_PASSKEY);
                    context.getClaims().claim("amr", amr(SecurityConstants.AMR_PASSKEY));
                } else if (context.getPrincipal() instanceof UsernamePasswordAuthenticationToken) {
                    log.debug("ACR: password");
                    context.getClaims().claim("acr", SecurityConstants.ACR_PASSWORD);
                    context.getClaims().claim("amr", amr(SecurityConstants.AMR_PASSWORD));
                }
            }
        };
    }

    /**
     * ID トークンの claim は認可の保存（oauth2_authorization の JSON）にも入り、読み戻すときに Jackson の allowlist で型を確かめる。
     * {@code List.of} の型は allowlist に無く、リフレッシュ・userinfo・取り消しが読み戻しで落ちる（docs/harness.md §7.11）ので ArrayList にする。
     */
    private static List<String> amr(List<String> values) {
        return new ArrayList<>(values);
    }

    /**
     * 発行者（issuer）を設定で固定する。要求のスキーム・Host から決めると、プロキシの背後で http になったり、
     * ホスト名ごとに iss・メタデータが変わったりする（RFC 9207 §2.4・RFC 8414 §3.3。docs/harness.md §7.9）。
     * 値は APP_ISSUER、無ければ APP_BASE_URL。どちらも無い・形が違うなら起動しない。
     */
    @Bean
    public AuthorizationServerSettings authorizationServerSettings(@Value("${app.issuer:}") String issuer,
            @Value("${app.issuer-allow-http-loopback:false}") boolean allowHttpLoopback) {
        requireValidIssuer(issuer, allowHttpLoopback);
        log.info("Issuer: {}", issuer);
        return AuthorizationServerSettings.builder().issuer(issuer).build();
    }

    /**
     * RFC 8414 §2：issuer は https・クエリとフラグメントなし。
     * 方針：利用者情報・パス（末尾の / を含む）・大文字のスキームとホストも拒む（ブラウザが送る origin・パスキーの RP ID は小文字。§7.10）。パスつきの issuer は、エンドポイントを根元でしか受けないこのサーバでは動かない。
     * 例外：allowHttpLoopback（dev とテストのプロファイルだけ true）のとき、loopback（localhost・127.0.0.1・[::1]）の http を許す。
     * 拒むときのメッセージに値は入れない（利用者情報つきの値でパスワードがログに出ないように）。
     */
    /**
     * SPA の origin（SPA_ORIGIN）。形は issuer と同じ決まり（https・小文字・パスと末尾の / なし）で、http は IP の loopback
     * （127.0.0.1・[::1]）だけ。localhost は使わない（RFC 8252 §8.3。規約 oauth/redirect-uri-https と同じ）。形が違えば起動しない。
     * 拒むときのメッセージに値は入れない。
     */
    static void requireValidSpaOrigin(String origin) {
        String problem = issuerProblem(origin, true);
        if (problem == null && "http".equals(URI.create(origin).getScheme()) && "localhost".equals(URI.create(origin).getHost())) {
            problem = "must be https";
        }
        if (problem != null) {
            if (problem.startsWith("must be https")) {
                problem = "must be https (http only for 127.0.0.1 or [::1])";
            }
            throw new IllegalStateException("SPA_ORIGIN is not a valid origin: " + problem);
        }
    }

    static void requireValidIssuer(String issuer, boolean allowHttpLoopback) {
        String problem = issuerProblem(issuer, allowHttpLoopback);
        if (problem != null) {
            throw new IllegalStateException("APP_ISSUER (or APP_BASE_URL) is not a valid issuer: " + problem);
        }
    }

    private static String issuerProblem(String issuer, boolean allowHttpLoopback) {
        if (issuer == null || issuer.isBlank()) {
            return "not set";
        }
        URI uri;
        try {
            uri = new URI(issuer);
        } catch (URISyntaxException e) {
            return "not a valid URL";
        }
        if (!uri.isAbsolute() || uri.getHost() == null) {
            return "not an absolute URL with a host";
        }
        if (uri.getRawUserInfo() != null) {
            return "must not contain user info";
        }
        if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
            return "must not contain a query or fragment";
        }
        if (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) {
            return "must not contain a path or a trailing slash";
        }
        if (!uri.getHost().equals(uri.getHost().toLowerCase(java.util.Locale.ROOT))
                || !uri.getScheme().equals(uri.getScheme().toLowerCase(java.util.Locale.ROOT))) {
            return "scheme and host must be lowercase";
        }
        if ("https".equals(uri.getScheme())) {
            return null;
        }
        String host = uri.getHost();
        boolean loopback = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]");
        if (allowHttpLoopback && loopback && "http".equals(uri.getScheme())) {
            return null;
        }
        return allowHttpLoopback ? "must be https (http only for localhost, 127.0.0.1 or [::1])" : "must be https";
    }

}
