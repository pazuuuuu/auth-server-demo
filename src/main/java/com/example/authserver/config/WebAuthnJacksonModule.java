package com.example.authserver.config;

import java.util.Collection;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.databind.module.SimpleModule;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;

/**
 * パスキーでログインした利用者の認証（{@link WebAuthnAuthentication}）を、認可の保存（oauth2_authorization の attributes・JSON）で
 * 読み書きできるようにする。Spring Security 6.4 にはこの mixin が無く、無いと認可コードの発行で
 * 「allowlist に無い」として失敗する（パスキーの利用者は OIDC のトークンを受け取れない）。docs/harness.md §7.8。
 *
 * <p>保存するのは利用者名・user handle・表示名と権限だけ。認証の詳細（IP 等）は保存しない。</p>
 */
public class WebAuthnJacksonModule extends SimpleModule {

    public WebAuthnJacksonModule() {
        super(WebAuthnJacksonModule.class.getName());
    }

    @Override
    public void setupModule(SetupContext context) {
        context.setMixInAnnotations(WebAuthnAuthentication.class, WebAuthnAuthenticationMixin.class);
        context.setMixInAnnotations(ImmutablePublicKeyCredentialUserEntity.class, UserEntityMixin.class);
        context.setMixInAnnotations(Bytes.class, BytesMixin.class);
    }

    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
    @JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.NONE, getterVisibility = JsonAutoDetect.Visibility.PUBLIC_ONLY,
            isGetterVisibility = JsonAutoDetect.Visibility.NONE)
    @JsonIgnoreProperties(value = {"credentials", "details", "name"}, ignoreUnknown = true)
    abstract static class WebAuthnAuthenticationMixin {

        @JsonCreator
        WebAuthnAuthenticationMixin(@JsonProperty("principal") PublicKeyCredentialUserEntity principal,
                @JsonProperty("authorities") Collection<? extends GrantedAuthority> authorities) {
        }
    }

    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
    @JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.NONE, getterVisibility = JsonAutoDetect.Visibility.PUBLIC_ONLY,
            isGetterVisibility = JsonAutoDetect.Visibility.NONE)
    @JsonIgnoreProperties(ignoreUnknown = true)
    abstract static class UserEntityMixin {

        @JsonCreator
        UserEntityMixin(@JsonProperty("name") String name, @JsonProperty("id") Bytes id,
                @JsonProperty("displayName") String displayName) {
        }
    }

    /** user handle は base64url の文字列で保存する。 */
    abstract static class BytesMixin {

        @JsonValue
        abstract String toBase64UrlString();

        @JsonCreator
        static Bytes fromBase64(String value) {
            return Bytes.fromBase64(value);
        }
    }
}
