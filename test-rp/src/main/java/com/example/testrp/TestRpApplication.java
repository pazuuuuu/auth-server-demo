package com.example.testrp;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/** 認可サーバを手元のブラウザで試すための RP（docs/test-rp.md）。本番では動かさない。 */
@SpringBootApplication
public class TestRpApplication {

    public static void main(String[] args) {
        SpringApplication.run(TestRpApplication.class, args);
    }
}
