package com.example.testrp;

import java.util.Map;
import java.util.TreeMap;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * トップ画面。ログインしていなければログインの入口、していれば ID トークン・userinfo・アクセストークンの中身を見せる。
 * トークンの値そのものは画面に出さない（中身の claim と期限・scope だけ）。
 */
@Controller
public class HomeController {

    private final OAuth2AuthorizedClientRepository authorizedClients;

    public HomeController(OAuth2AuthorizedClientRepository authorizedClients) {
        this.authorizedClients = authorizedClients;
    }

    @GetMapping("/")
    public String home(@AuthenticationPrincipal OidcUser user, OAuth2AuthenticationToken authentication,
            HttpServletRequest request, Model model) {
        if (user == null) {
            return "index";
        }
        model.addAttribute("idTokenClaims", new TreeMap<>(user.getIdToken().getClaims()));
        model.addAttribute("userInfoClaims", user.getUserInfo() == null ? Map.of() : new TreeMap<>(user.getUserInfo().getClaims()));
        OAuth2AuthorizedClient client = authorizedClients.loadAuthorizedClient(
                authentication.getAuthorizedClientRegistrationId(), authentication, request);
        if (client != null) {
            model.addAttribute("accessTokenScopes", new java.util.TreeSet<>(client.getAccessToken().getScopes()));
            model.addAttribute("accessTokenExpiresAt", client.getAccessToken().getExpiresAt());
            model.addAttribute("hasRefreshToken", client.getRefreshToken() != null);
        }
        return "index";
    }
}
