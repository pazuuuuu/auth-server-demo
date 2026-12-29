package com.example.authserver.web;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class LoginController {

    private final boolean signupEnabled;

    public LoginController(@Value("${app.signup.enabled:true}") boolean signupEnabled) {
        this.signupEnabled = signupEnabled;
    }

    @GetMapping("/login")
    public String login(Model model) {
        // 登録の画面へのリンクは、登録を受け付けているときだけ出す（docs/deploy.md §10）
        model.addAttribute("signupEnabled", signupEnabled);
        return "login";
    }

    @GetMapping("/")
    public String index() {
        return "index";
    }

}
