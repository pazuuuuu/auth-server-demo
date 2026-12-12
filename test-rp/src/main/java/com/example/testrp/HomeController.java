package com.example.testrp;

import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * トップ（ログインの入口）と、ログインした後の画面（ID トークン・userinfo の claim と、アクセストークンの scope・期限）。
 * トークンの値そのものは画面に出さない（docs/test-rp.md）。
 */
@Controller
public class HomeController {

    @GetMapping("/")
    public String home(@AuthenticationPrincipal OidcUser user) {
        return user == null ? "index" : "redirect:/me";
    }

    @GetMapping("/me")
    public String me(@AuthenticationPrincipal OidcUser user,
            @RegisteredOAuth2AuthorizedClient("oidc-client") OAuth2AuthorizedClient client, Model model) {
        model.addAttribute("idTokenClaims", new TreeMap<>(user.getIdToken().getClaims()));
        model.addAttribute("userInfoClaims", user.getUserInfo() == null ? Map.of() : new TreeMap<>(user.getUserInfo().getClaims()));
        model.addAttribute("accessTokenScopes", new TreeSet<>(client.getAccessToken().getScopes()));
        model.addAttribute("accessTokenExpiresAt", client.getAccessToken().getExpiresAt());
        model.addAttribute("hasRefreshToken", client.getRefreshToken() != null);
        return "index";
    }
}
