package com.example.authserver.config;

import com.example.authserver.data.User;
import com.example.authserver.data.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class UserConfig {

    private static final Logger log = LoggerFactory.getLogger(UserConfig.class);

    @Bean
    public PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    /**
     * 開発用のデモ利用者（user）。{@code dev} プロファイルで、環境変数 DEMO_USER_PASSWORD があるときだけ作る（あれば上書き）。
     */
    @Bean
    @Profile("dev")
    public ApplicationRunner dataLoader(UserRepository userRepository, PasswordEncoder passwordEncoder,
            @Value("${app.demo-user.password:}") String demoPassword) {
        return args -> {
            if (demoPassword.isBlank()) {
                log.warn("DEMO_USER_PASSWORD is not set; the demo user is not created");
                return;
            }
            // 既にあっても DEMO_USER_PASSWORD で上書きする（以前の版が作った既知のパスワードを残さない）
            // 既にいればパスワードだけ変える（new User で上書きすると、返り値は DB に無い内部 ID を持つ＝docs/harness.md §7.14）
            User user = userRepository.findById("user").orElseGet(() -> new User("user", null, true));
            user.setPassword(passwordEncoder.encode(demoPassword));
            userRepository.save(user);
        };
    }
}
