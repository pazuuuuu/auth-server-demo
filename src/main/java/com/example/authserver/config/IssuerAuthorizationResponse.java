package com.example.authserver.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.web.DefaultRedirectStrategy;
import org.springframework.security.web.RedirectStrategy;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

/**
 * 認可エンドポイントの応答（コードもエラーも）に発行者 {@code iss} を付ける（RFC 9207。発行者の取り違え＝mix-up の対策）。
 * Spring Authorization Server 1.4 の既定の応答（OAuth2AuthorizationEndpointFilter）と同じ形に {@code iss} を足しただけ。
 * 転送先が確かめられていないエラー（登録の無い redirect_uri 等）は、既定と同じく転送せず 400 にする。docs/harness.md §7.8。
 */
final class IssuerAuthorizationResponse {

    private static final RedirectStrategy REDIRECT = new DefaultRedirectStrategy();

    private IssuerAuthorizationResponse() {
    }

    static AuthenticationSuccessHandler success() {
        return IssuerAuthorizationResponse::onSuccess;
    }

    static AuthenticationFailureHandler failure() {
        return IssuerAuthorizationResponse::onFailure;
    }

    private static void onSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication)
            throws IOException {
        OAuth2AuthorizationCodeRequestAuthenticationToken result = (OAuth2AuthorizationCodeRequestAuthenticationToken) authentication;
        UriComponentsBuilder uri = UriComponentsBuilder.fromUriString(result.getRedirectUri())
                .queryParam(OAuth2ParameterNames.CODE, result.getAuthorizationCode().getTokenValue());
        if (StringUtils.hasText(result.getState())) {
            uri.queryParam(OAuth2ParameterNames.STATE, encode(result.getState()));
        }
        REDIRECT.sendRedirect(request, response, withIssuer(uri).build(true).toUriString());
    }

    private static void onFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException {
        OAuth2AuthorizationCodeRequestAuthenticationException ex = (OAuth2AuthorizationCodeRequestAuthenticationException) exception;
        OAuth2Error error = ex.getError();
        OAuth2AuthorizationCodeRequestAuthenticationToken requested = ex.getAuthorizationCodeRequestAuthentication();
        if (requested == null || !StringUtils.hasText(requested.getRedirectUri())) {
            response.sendError(HttpStatus.BAD_REQUEST.value(), error.toString());
            return;
        }
        UriComponentsBuilder uri = UriComponentsBuilder.fromUriString(requested.getRedirectUri())
                .queryParam(OAuth2ParameterNames.ERROR, error.getErrorCode());
        if (StringUtils.hasText(error.getDescription())) {
            uri.queryParam(OAuth2ParameterNames.ERROR_DESCRIPTION, encode(error.getDescription()));
        }
        if (StringUtils.hasText(error.getUri())) {
            uri.queryParam(OAuth2ParameterNames.ERROR_URI, encode(error.getUri()));
        }
        if (StringUtils.hasText(requested.getState())) {
            uri.queryParam(OAuth2ParameterNames.STATE, encode(requested.getState()));
        }
        REDIRECT.sendRedirect(request, response, withIssuer(uri).build(true).toUriString());
    }

    private static UriComponentsBuilder withIssuer(UriComponentsBuilder uri) {
        return uri.queryParam("iss", encode(AuthorizationServerContextHolder.getContext().getIssuer()));
    }

    private static String encode(String value) {
        return UriUtils.encode(value, StandardCharsets.UTF_8);
    }
}
