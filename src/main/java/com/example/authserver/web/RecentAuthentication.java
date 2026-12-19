package com.example.authserver.web;

import jakarta.servlet.http.HttpSession;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * このセッションで最後に本人確認（ログイン・パスワードの入れ直し）をした時刻。パスキーの登録の前に、直近かを確かめる
 * （docs/harness.md §7.13・Q1 案A：直近5分以内のログインなら入れ直しを省く）。時刻はセッションに置き、表は作らない。
 */
public final class RecentAuthentication {

    /** 直近とみなす長さ。決めた仕様（Q1）。変えるなら判断を仰ぐ。 */
    public static final Duration WINDOW = Duration.ofMinutes(5);

    static final String ATTRIBUTE = RecentAuthentication.class.getName() + ".AUTHENTICATED_AT";

    private RecentAuthentication() {
    }

    public static void record(HttpSession session, Clock clock) {
        session.setAttribute(ATTRIBUTE, clock.millis());
    }

    /** 記録が無い・未来の時刻・WINDOW より古いものは直近でない。ちょうど WINDOW は直近に含める。 */
    public static boolean isRecent(HttpSession session, Clock clock) {
        if (session == null || !(session.getAttribute(ATTRIBUTE) instanceof Long at)) {
            return false;
        }
        Instant authenticatedAt = Instant.ofEpochMilli(at);
        Instant now = Instant.ofEpochMilli(clock.millis());
        return !authenticatedAt.isAfter(now) && !authenticatedAt.plus(WINDOW).isBefore(now);
    }
}
