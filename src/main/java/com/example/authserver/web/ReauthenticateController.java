package com.example.authserver.web;

import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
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

    public ReauthenticateController(UserDetailsService users, PasswordEncoder passwordEncoder, ObjectProvider<Clock> clock) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.clock = clock.getIfAvailable(Clock::systemUTC);
    }

    @GetMapping("/reauthenticate")
    public String form() {
        return "reauthenticate";
    }

    @PostMapping("/reauthenticate")
    public String reauthenticate(@RequestParam("password") String password, Authentication authentication, HttpSession session) {
        if (!matches(authentication.getName(), password)) {
            return "redirect:/reauthenticate?error";
        }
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
