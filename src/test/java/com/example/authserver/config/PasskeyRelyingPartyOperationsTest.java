package com.example.authserver.config;

import org.junit.jupiter.api.Test;
import com.webauthn4j.verifier.exception.BadOriginException;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.RelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 登録の失敗の包み方（§7.18）と、challenge の期限の確認のうち、サーバが作る challenge では通らない守りの分岐（形が違う・発行時刻が未来）を確かめる（docs/harness.md §7.11）。
 * 期限そのもの（過ぎたら断る・ちょうどなら通す）は PasskeyVerificationTest が要求で確かめている。
 */
class PasskeyRelyingPartyOperationsTest {

    private static final Instant NOW = Instant.parse("2026-12-19T00:00:00Z");

    private final WebAuthnRelyingPartyOperations delegate = mock(WebAuthnRelyingPartyOperations.class);
    private final UserCredentialRepository userCredentials = mock(UserCredentialRepository.class);
    private final PasskeyRelyingPartyOperations operations =
            new PasskeyRelyingPartyOperations(delegate, userCredentials, Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void 形の違うchallengeは検証に回さず断る() {
        assertThatThrownBy(() -> operations.authenticate(request(new Bytes(new byte[39]))))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> operations.authenticate(request(new Bytes(new byte[41]))))
                .isInstanceOf(IllegalArgumentException.class);
        verify(delegate, never()).authenticate(any());
    }

    @Test
    void 発行時刻が未来のchallengeは検証に回さず断る() {
        Bytes future = PasskeyRelyingPartyOperations.newChallenge(Clock.fixed(NOW.plusMillis(1), ZoneOffset.UTC));

        assertThatThrownBy(() -> operations.authenticate(request(future))).isInstanceOf(IllegalArgumentException.class);
        verify(delegate, never()).authenticate(any());
    }

    @Test
    void 期限の内のchallengeは検証に回す() {
        Bytes fresh = PasskeyRelyingPartyOperations.newChallenge(Clock.fixed(NOW.minus(Duration.ofMinutes(1)), ZoneOffset.UTC));
        RelyingPartyAuthenticationRequest request = request(fresh);

        operations.authenticate(request);

        verify(delegate).authenticate(request);
    }

    // --- 登録の失敗の包み方（docs/harness.md §7.18）。包むのは利用者側の失敗だけで、サーバ側の例外は包まない ---

    @Test
    void 登録の検証の例外は原因を付けて断りの例外に包む() {
        BadOriginException failure = new BadOriginException("bad origin");
        RelyingPartyRegistrationRequest request = registration(fresh());
        when(delegate.registerCredential(request)).thenThrow(failure);

        assertThatThrownBy(() -> operations.registerCredential(request))
                .isInstanceOf(PasskeyRegistrationRejectedException.class).hasCause(failure);
    }

    @Test
    void 登録でサーバ側の例外は包まずそのまま投げる() {
        IllegalStateException failure = new IllegalStateException("database is down");
        RelyingPartyRegistrationRequest request = registration(fresh());
        when(delegate.registerCredential(request)).thenThrow(failure);

        assertThatThrownBy(() -> operations.registerCredential(request)).isSameAs(failure);
    }

    @Test
    void 期限を過ぎた登録は検証に回さず断りの例外にする() {
        Bytes expired = PasskeyRelyingPartyOperations.newChallenge(
                Clock.fixed(NOW.minus(PasskeyRelyingPartyOperations.CHALLENGE_LIFETIME).minusSeconds(1), ZoneOffset.UTC));

        assertThatThrownBy(() -> operations.registerCredential(registration(expired)))
                .isInstanceOf(PasskeyRegistrationRejectedException.class);
        verify(delegate, never()).registerCredential(any());
    }

    private static Bytes fresh() {
        return PasskeyRelyingPartyOperations.newChallenge(Clock.fixed(NOW.minus(Duration.ofMinutes(1)), ZoneOffset.UTC));
    }

    @SuppressWarnings("unchecked")
    private static RelyingPartyRegistrationRequest registration(Bytes challenge) {
        PublicKeyCredentialCreationOptions options = mock(PublicKeyCredentialCreationOptions.class);
        when(options.getChallenge()).thenReturn(challenge);
        AuthenticatorAttestationResponse response = mock(AuthenticatorAttestationResponse.class);
        when(response.getAttestationObject()).thenReturn(new Bytes(new byte[] {1}));
        when(response.getClientDataJSON()).thenReturn(new Bytes(new byte[] {1}));
        PublicKeyCredential<AuthenticatorAttestationResponse> credential = mock(PublicKeyCredential.class);
        when(credential.getRawId()).thenReturn(new Bytes(new byte[] {1}));
        when(credential.getResponse()).thenReturn(response);
        RelyingPartyRegistrationRequest request = mock(RelyingPartyRegistrationRequest.class);
        when(request.getCreationOptions()).thenReturn(options);
        when(request.getPublicKey()).thenReturn(new RelyingPartyPublicKey(credential, "test key"));
        return request;
    }

    private static RelyingPartyAuthenticationRequest request(Bytes challenge) {
        RelyingPartyAuthenticationRequest request = mock(RelyingPartyAuthenticationRequest.class);
        when(request.getRequestOptions()).thenReturn(PublicKeyCredentialRequestOptions.builder()
                .challenge(challenge).rpId("localhost").build());
        return request;
    }
}
