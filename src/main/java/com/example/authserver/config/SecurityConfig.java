package com.example.authserver.config;

import java.util.Map;

import org.springframework.beans.factory.annotation.Value;

import org.springframework.web.cors.CorsConfigurationSource;

import com.example.authserver.data.JdbcPublicKeyCredentialUserEntityRepository;
import com.example.authserver.data.JdbcUserCredentialRepository;
import com.example.authserver.data.LoginNameUserDetailsService;
import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.DefaultAuthenticationEventPublisher;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.actuate.autoconfigure.security.servlet.EndpointRequest;
import org.springframework.boot.actuate.health.HealthEndpoint;
import org.springframework.boot.actuate.metrics.export.prometheus.PrometheusScrapeEndpoint;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationFilter;
import org.springframework.context.ApplicationEventPublisher;
import com.example.authserver.web.PasskeyRegistrationRejectedFilter;
import com.example.authserver.web.ReauthenticationRequiredFilter;
import com.example.authserver.service.LoginLockedException;
import org.springframework.security.web.authentication.ExceptionMappingAuthenticationFailureHandler;
import com.example.authserver.service.LoginAttemptLimiter;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

import java.time.Clock;
import java.util.List;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);

    /**
     * 管理用ポート（management.server.port・既定 8081）の health と prometheus だけを認証なしで通す（docs/SLO.md §6）。
     * 守りはポートを外に出さないこと（2026-10-17 利用者判断）。ほかの actuator は公開していない（exposure.include）。
     */
    @Bean
    @Order(0)
    public SecurityFilterChain managementSecurityFilterChain(HttpSecurity http) throws Exception {
        http
            .securityMatcher(EndpointRequest.to(HealthEndpoint.class, PrometheusScrapeEndpoint.class))
            .authorizeHttpRequests((authorize) -> authorize.anyRequest().permitAll())
            .requestCache((cache) -> cache.disable())
            .sessionManagement((session) -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    /** SPA が呼ぶ窓口の CORS（BrowserClientCors）。origin は設定 app.spa-origin（SPA_ORIGIN）。2つのチェーンで同じものを使う。 */
    @Bean
    public CorsConfigurationSource browserClientCors(
            @Value("${app.spa-origin:" + AuthorizationServerConfig.DEFAULT_SPA_ORIGIN + "}") String spaOrigin) {
        return BrowserClientCors.source(spaOrigin);
    }

    /** RFC 9449 §5.1 のメタデータの名前。DPoP は使わないので出さない。 */
    static final String DPOP_SIGNING_ALGS = "dpop_signing_alg_values_supported";

    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http,
            CorsConfigurationSource browserClientCors) throws Exception {
        OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);
        http.getConfigurer(OAuth2AuthorizationServerConfigurer.class)
            // 認可の応答とエラーに iss を付け、メタデータでも示す（RFC 9207・docs/harness.md §7.8）
            .authorizationEndpoint((endpoint) -> endpoint
                .authorizationResponseHandler(IssuerAuthorizationResponse.success())
                .errorResponseHandler(IssuerAuthorizationResponse.failure()))
            // DPoP は使わないので、メタデータにも出さない（docs/harness.md §7.16）
            .authorizationServerMetadataEndpoint((metadata) -> metadata
                .authorizationServerMetadataCustomizer((m) -> m.claim("authorization_response_iss_parameter_supported", true)
                    .claims((claims) -> claims.remove(DPOP_SIGNING_ALGS))))
            .oidc((oidc) -> oidc	// Enable OpenID Connect 1.0
                .providerConfigurationEndpoint((provider) -> provider
                    .providerConfigurationCustomizer((m) -> m.claim("authorization_response_iss_parameter_supported", true)
                        .claims((claims) -> claims.remove(DPOP_SIGNING_ALGS)))));
        http
            // DPoP の証明は認可サーバに渡す前に取り除き、トークンは Bearer で出す（docs/harness.md §7.5 の判断3・§7.16）
            .addFilterBefore(new IgnoreDPoPFilter(), org.springframework.security.web.session.DisableEncodeUrlFilter.class)
            // ブラウザだけで動くテスト用 RP（SPA）が呼ぶ窓口にだけ CORS を許す（BrowserClientCors・docs/test-rp.md §5）
            .cors((cors) -> cors.configurationSource(browserClientCors))
            // Redirect to the login page when not authenticated from the
            // authorization endpoint
            .exceptionHandling((exceptions) -> exceptions
                .defaultAuthenticationEntryPointFor(
                    new LoginUrlAuthenticationEntryPoint(SecurityConstants.LOGIN_URL),
                    htmlOnly()
                )
            )
            // Accept access tokens for User Info and/or Client Registration
            .oauth2ResourceServer((resourceServer) -> resourceServer
                .jwt(Customizer.withDefaults()));

        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http, ObjectProvider<Clock> clock,
            ApplicationEventPublisher events, UserRepository users, PasswordEncoder passwordEncoder,
            WebAuthnRelyingPartyOperations relyingPartyOperations, UserDetailsService userDetailsService,
            CorsConfigurationSource browserClientCors, LoginAttemptLimiter loginAttempts) throws Exception {
        http
            // フォームのログインは利用者名で探す（ログインした後の名前は内部 ID＝docs/harness.md §7.14）。
            // 親の認証マネージャー（ID で探す UserDetailsService の Bean）には流さない：利用者名の欄に ID を入れてもログインさせない
            .authenticationManager(new RateLimitedAuthenticationManager(passwordLoginManager(users, passwordEncoder, events), loginAttempts))
            // 上のチェーンはトークンの窓口を POST、userinfo を GET・POST だけ受けるので、ブラウザの事前確認（OPTIONS）はこちらに来る。
            // 同じ設定で答える（許すのは BrowserClientCors の窓口だけで、ログイン・同意の画面には付かない）
            .cors((cors) -> cors.configurationSource(browserClientCors))
            .authorizeHttpRequests((authorize) -> authorize
                .requestMatchers(
                    SecurityConstants.LOGIN_URL, 
                    SecurityConstants.CSS_Resources, 
                    SecurityConstants.IMAGES_Resources, 
                    SecurityConstants.ERROR_URL, 
                    SecurityConstants.FORGOT_PASSWORD_PREFIX, 
                    SecurityConstants.RESET_PASSWORD_PREFIX, 
                    SecurityConstants.SIGNUP_URL, 
                    SecurityConstants.WEBAUTHN_PREFIX, 
                    SecurityConstants.LOGIN_WEBAUTHN_PREFIX
                ).permitAll()
                .anyRequest().authenticated()
            )
            // CSRF は全経路で有効（再設定のフォームも th:action でトークンが入る）
            // Form login handles the redirect to the login page from the
            // authorization server filter chain
            .formLogin(form -> form
                .loginPage(SecurityConstants.LOGIN_URL)
                // 失敗の回数の上限で断ったときは ?locked（docs/deploy.md §11）。ほかの失敗は今までどおり ?error
                .failureHandler(loginFailureHandler())
                .permitAll()
            )
            // RP ID・origin と検証の強さは webAuthnRelyingPartyOperations の Bean が決める（DSL の rpId 等は Bean があると使われない）
            .webAuthn(Customizer.withDefaults())
            // パスキーの登録の前に、直近（5分）に本人確認をしたかを確かめる（docs/harness.md §7.13・Q1）。
            // WebAuthn のフィルタ（認可のフィルタの直前）より前・CSRF の確認の後に置く
            .addFilterAfter(new ReauthenticationRequiredFilter(clock.getIfAvailable(Clock::systemUTC)), CsrfFilter.class)
            // 登録の検証で落ちた応答を 500 ではなく 400 にする（§7.18）。Spring の登録のフィルタより前（外側）に置く
            .addFilterAfter(new PasskeyRegistrationRejectedFilter(), CsrfFilter.class);

        SecurityFilterChain chain = http.build();
        sameSessionHandlingAsPasswordLogin(chain, http.getSharedObject(SessionAuthenticationStrategy.class), events,
                new ProviderManager(new PasskeyLoginAuthenticationProvider(relyingPartyOperations, userDetailsService)));
        return chain;
    }

    static ExceptionMappingAuthenticationFailureHandler loginFailureHandler() {
        ExceptionMappingAuthenticationFailureHandler handler = new ExceptionMappingAuthenticationFailureHandler();
        handler.setDefaultFailureUrl(SecurityConstants.LOGIN_URL + "?error");
        handler.setExceptionMappings(Map.of(LoginLockedException.class.getName(), SecurityConstants.LOGIN_URL + "?locked"));
        return handler;
    }

    static AuthenticationManager passwordLoginManager(UserRepository users, PasswordEncoder passwordEncoder,
            ApplicationEventPublisher events) {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
        provider.setUserDetailsService(new LoginNameUserDetailsService(users));
        provider.setPasswordEncoder(passwordEncoder);
        ProviderManager manager = new ProviderManager(provider);
        manager.setAuthenticationEventPublisher(new DefaultAuthenticationEventPublisher(events));
        return manager;
    }

    /**
     * パスキーのログインも、パスワードのログインと同じセッションの扱いにする（docs/harness.md §7.13）：
     * フォームのログインと同じ SessionAuthenticationStrategy（セッション ID の付け替え・CSRF トークンの作り直し）と、
     * ログイン成功のイベントの出し先（直近のログインの記録）と、利用者の状態も確かめる認証マネージャー（無効な利用者を通さない）を、
     * 組み上がったチェーンのパスキーのログインのフィルタに渡す。
     */
    static void sameSessionHandlingAsPasswordLogin(SecurityFilterChain chain, SessionAuthenticationStrategy sessionStrategy,
            ApplicationEventPublisher events, AuthenticationManager passkeyLogin) {
        if (sessionStrategy == null) {
            throw new IllegalStateException("SessionAuthenticationStrategy is not configured");
        }
        List<WebAuthnAuthenticationFilter> filters = chain.getFilters().stream()
            .filter(WebAuthnAuthenticationFilter.class::isInstance).map(WebAuthnAuthenticationFilter.class::cast).toList();
        if (filters.size() != 1) {
            throw new IllegalStateException("expected one WebAuthnAuthenticationFilter but found " + filters.size());
        }
        filters.get(0).setSessionAuthenticationStrategy(sessionStrategy);
        filters.get(0).setApplicationEventPublisher(events);
        // パスキーの検証の後に、利用者の状態（無効など）も確かめる（docs/harness.md §7.15）
        filters.get(0).setAuthenticationManager(passkeyLogin);
    }

    /**
     * ログイン画面へ転送するのは、text/html を明示した要求（ブラウザ）だけ。Accept なし・{@code *}/{@code *} の要求（機械）には
     * 401 を返す（RFC 7662 §2.3・RFC 7009 §2.2.1・RFC 6750 §3.1。docs/harness.md §7.8）。
     */
    private static MediaTypeRequestMatcher htmlOnly() {
        MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
        matcher.setIgnoredMediaTypes(java.util.Set.of(MediaType.ALL));
        return matcher;
    }

    /**
     * パスキーの検証。RP ID・origin は issuer から作り（docs/harness.md §7.10）、attestation なし・challenge の期限を足す（§7.11。UV は必須にしない＝Q5）。
     * 時計はテストで差し替えられるよう、Clock の Bean があればそれを使う。
     */
    @Bean
    public WebAuthnRelyingPartyOperations webAuthnRelyingPartyOperations(PublicKeyCredentialUserEntityRepository userEntities,
            UserCredentialRepository userCredentials, AuthorizationServerSettings authorizationServerSettings,
            ObjectProvider<Clock> clock, UserRepository users) {
        WebAuthnRelyingParty relyingParty = WebAuthnRelyingParty.fromIssuer(authorizationServerSettings.getIssuer());
        if (relyingParty.idIsIpAddress()) {
            // issuer としては正しいので起動は止めない。パスキーだけが使えない
            log.warn("Passkeys will not work: the issuer host is an IP address, which browsers reject as a WebAuthn RP ID. Use a domain name such as localhost");
        }
        return PasskeyRelyingPartyOperations.create(userEntities, userCredentials, relyingParty,
                SecurityConstants.RP_NAME, clock.getIfAvailable(Clock::systemUTC),
                // 端末のパスキーの一覧に出す名前は利用者名（保存する user_entities.name は内部 ID のまま＝§7.14 D4）
                (userId) -> users.findByUserId(userId).map(User::getUsername).orElse(userId));
    }

    /** 登録済みのパスキーは DB に置く（再起動・複数台でも消えない。docs/SLO.md §7）。 */
    @Bean
    public UserCredentialRepository userCredentialRepository(JdbcTemplate jdbcTemplate) {
        return new JdbcUserCredentialRepository(jdbcTemplate);
    }

    /** パスキーの user handle と利用者名の対応も DB に置く（メモリのままだと再起動で user handle が変わり、パスキーと結び付かない）。 */
    @Bean
    public PublicKeyCredentialUserEntityRepository publicKeyCredentialUserEntityRepository(JdbcTemplate jdbcTemplate) {
        return new JdbcPublicKeyCredentialUserEntityRepository(jdbcTemplate);
    }

}
