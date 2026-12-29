package com.example.authserver.config;

import com.example.authserver.service.SignupExpiryService;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * 登録から30日たった利用者を、起動の1分後と、その後1時間ごとに消す（docs/deploy.md §12）。
 * Render の無料枠は使われないと止まるので、止まっている間は消さない。起き上がった後の最初の回で、たまった分をまとめて消す。
 * テストでは止める（`app.signup.expiry.enabled=false`。テストは {@link SignupExpiryService} を時計を渡して直接呼ぶ）。
 */
@Configuration(proxyBeanMethods = false)
@EnableScheduling
@ConditionalOnProperty(name = "app.signup.expiry.enabled", havingValue = "true", matchIfMissing = true)
class SignupExpirySchedule {

    private final SignupExpiryService expiry;

    SignupExpirySchedule(SignupExpiryService expiry) {
        this.expiry = expiry;
    }

    @Scheduled(initialDelayString = "PT1M", fixedDelayString = "PT1H")
    void deleteExpired() {
        expiry.deleteExpired();
    }
}
