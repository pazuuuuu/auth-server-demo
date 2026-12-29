package com.example.authserver.web;

import com.example.authserver.service.SignupRateLimiter;
import com.example.authserver.service.SignupService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

/**
 * 誰でも登録できる画面（docs/deploy.md §10）。{@code app.signup.enabled=false} なら、画面も送信も無い（404）。
 * 登録した後は自動でログインさせず、ログインの画面へ戻す（RP から来たときの認可の要求はセッションに残り、ログインの後に続く）。
 */
@Controller
public class SignupController {

    private final SignupService signupService;
    private final boolean enabled;

    public SignupController(SignupService signupService, @Value("${app.signup.enabled:true}") boolean enabled) {
        this.signupService = signupService;
        this.enabled = enabled;
    }

    @GetMapping("/signup")
    public String signupForm() {
        requireEnabled();
        return "signup";
    }

    @PostMapping("/signup")
    public String signup(@RequestParam(name = "username", defaultValue = "") String username,
            @RequestParam(name = "password", defaultValue = "") String password,
            @RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
            HttpServletRequest request, HttpServletResponse response, Model model) {
        requireEnabled();
        // 送り元は Tomcat が決めたもの（プロキシの背後では server.tomcat.remoteip.remote-ip-header のヘッダーから。Render では CF-Connecting-IP＝
        // docs/deploy.md §10.2）。ヘッダーを自分では読まない
        SignupService.Result result = signupService.signUp(SignupRateLimiter.clientKey(request.getRemoteAddr()),
                username, password, confirmPassword);
        if (result.outcome() == SignupService.Outcome.CREATED) {
            return "redirect:/login?signedup";
        }
        response.setStatus(switch (result.outcome()) {
            case RATE_LIMITED -> HttpStatus.TOO_MANY_REQUESTS.value();
            case CLOSED -> HttpStatus.FORBIDDEN.value();
            default -> HttpStatus.BAD_REQUEST.value();
        });
        model.addAttribute("error", result.message());
        model.addAttribute("username", username);
        return "signup";
    }

    private void requireEnabled() {
        if (!enabled) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }
}
