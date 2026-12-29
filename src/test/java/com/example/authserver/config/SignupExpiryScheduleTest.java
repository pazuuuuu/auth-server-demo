package com.example.authserver.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.scheduling.annotation.ScheduledAnnotationBeanPostProcessor;
import org.springframework.scheduling.config.FixedDelayTask;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 本番の設定（`app.signup.expiry.enabled=true`）では、30日たった利用者を消す処理が1時間ごとに予約される（docs/deploy.md §12）。
 * 起動の1分後に始まるので、このテストの間には動かない（文脈は終わったら閉じる。残すと、後のテストの間に共有の DB で動く）。
 */
@SpringBootTest(properties = "app.signup.expiry.enabled=true")
@DirtiesContext
class SignupExpiryScheduleTest {

    @Autowired
    ScheduledAnnotationBeanPostProcessor scheduled;

    @Test
    void 本番の設定では1時間ごとに消す処理が予約される() {
        assertThat(scheduled.getScheduledTasks()).anySatisfy(t -> {
            assertThat(t.getTask()).isInstanceOf(FixedDelayTask.class);
            FixedDelayTask task = (FixedDelayTask) t.getTask();
            assertThat(task.getIntervalDuration()).hasHours(1);
            assertThat(task.getRunnable().toString()).contains("SignupExpirySchedule.deleteExpired");
        });
    }
}
