package com.example.authserver.config;

import org.junit.jupiter.api.Test;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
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
 * challenge の期限の確認のうち、サーバが作る challenge では通らない守りの分岐（形が違う・発行時刻が未来）を確かめる（docs/harness.md §7.11）。
 * 期限そのもの（過ぎたら断る・ちょうどなら通す）は PasskeyVerificationTest が要求で確かめている。
 */
class PasskeyRelyingPartyOperationsTest {

    private static final Instant NOW = Instant.parse("2026-12-19T00:00:00Z");

    private final WebAuthnRelyingPartyOperations delegate = mock(WebAuthnRelyingPartyOperations.class);
    private final PasskeyRelyingPartyOperations operations =
            new PasskeyRelyingPartyOperations(delegate, Clock.fixed(NOW, ZoneOffset.UTC));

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

    private static RelyingPartyAuthenticationRequest request(Bytes challenge) {
        RelyingPartyAuthenticationRequest request = mock(RelyingPartyAuthenticationRequest.class);
        when(request.getRequestOptions()).thenReturn(PublicKeyCredentialRequestOptions.builder()
                .challenge(challenge).rpId("localhost").build());
        return request;
    }
}
