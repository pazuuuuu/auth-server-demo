package com.example.authserver.web;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.InteractiveAuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Clock;

/**
 * 画面からのログイン（パスワード・パスキー）が成功したら、その時刻をセッションに残す（RecentAuthentication）。
 * InteractiveAuthenticationSuccessEvent はログインのフィルタが出すもので、アクセストークンでの呼び出しでは出ない。
 * さらに認証の型で絞り、パスワードとパスキーのログインだけを記録する。
 */
@Component
public class RecentAuthenticationRecorder {

    private final Clock clock;

    public RecentAuthenticationRecorder(ObjectProvider<Clock> clock) {
        this.clock = clock.getIfAvailable(Clock::systemUTC);
    }

    @EventListener
    public void onLogin(InteractiveAuthenticationSuccessEvent event) {
        if (!countsAsRecentAuthentication(event.getAuthentication())) {
            return;
        }
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
            RecentAuthentication.record(attributes.getRequest().getSession(), clock);
        }
    }

    /**
     * 本人がその場で確かめたログイン（パスワード・パスキー）だけを記録する。ログインの方法を足すとき（remember-me 等）は、
     * ここで記録してよいかを決める（docs/harness.md §7.13）。
     */
    static boolean countsAsRecentAuthentication(Authentication authentication) {
        return authentication instanceof UsernamePasswordAuthenticationToken || authentication instanceof WebAuthnAuthentication;
    }
}
