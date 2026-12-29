package com.example.authserver.web;

import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import com.example.authserver.service.LoginAttemptLimiter;
import com.example.authserver.service.SignupRateLimiter;
import jakarta.servlet.http.HttpServletRequest;

import static com.example.authserver.service.LoginAttemptLimiter.Kind.REAUTHENTICATE;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.time.Clock;

/**
 * パスキーを登録する前のパスワードの入れ直し（docs/harness.md §7.13・Q1 案A）。ログイン中の利用者のパスワードだけを確かめる
 * （利用者名は受け取らない）。合えば時刻をセッションに残し、トップへ戻す。
 */
@Controller
public class ReauthenticateController {

    private final UserDetailsService users;
    private final PasswordEncoder passwordEncoder;
    private final Clock clock;

    private final LoginAttemptLimiter attempts;

    public ReauthenticateController(UserDetailsService users, PasswordEncoder passwordEncoder, ObjectProvider<Clock> clock,
            LoginAttemptLimiter attempts) {
        this.attempts = attempts;
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.clock = clock.getIfAvailable(Clock::systemUTC);
    }

    @GetMapping("/reauthenticate")
    public String form() {
        return "reauthenticate";
    }

    @PostMapping("/reauthenticate")
    public String reauthenticate(@RequestParam("password") String password, Authentication authentication, HttpSession session,
            HttpServletRequest request) {
        // 入れ直しの失敗もログインと同じ仕組みで数える（docs/deploy.md §11。盗んだセッションからパスワードを当て続けさせない）。
        // 利用者名の単位は内部 ID で、種類（入れ直し）を分けて、ログインの利用者名とは別に数える。送り元はログインと共有する
        String key = authentication.getName();
        String client = SignupRateLimiter.clientKey(request.getRemoteAddr());
        if (!attempts.tryBegin(REAUTHENTICATE, key, client)) {
            return "redirect:/reauthenticate?locked";
        }
        boolean ok;
        try {
            ok = matches(authentication.getName(), password);
        } catch (RuntimeException ex) {
            attempts.abandoned(REAUTHENTICATE, key, client);
            throw ex;
        }
        if (!ok) {
            return "redirect:/reauthenticate?error";
        }
        attempts.succeeded(REAUTHENTICATE, key, client);
        RecentAuthentication.record(session, clock);
        return "redirect:/?reauthenticated";
    }

    private boolean matches(String username, String password) {
        try {
            UserDetails user = users.loadUserByUsername(username);
            return user.isEnabled() && passwordEncoder.matches(password, user.getPassword());
        } catch (UsernameNotFoundException ex) {
            return false;
        }
    }
}
