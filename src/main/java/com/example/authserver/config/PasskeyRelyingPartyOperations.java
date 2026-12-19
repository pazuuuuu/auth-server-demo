package com.example.authserver.config;

import org.springframework.security.web.webauthn.api.AttestationConveyancePreference;
import org.springframework.security.web.webauthn.api.AuthenticatorSelectionCriteria;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.ResidentKeyRequirement;
import org.springframework.security.web.webauthn.api.UserVerificationRequirement;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialRequestOptionsRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.security.web.webauthn.management.Webauthn4JRelyingPartyOperations;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;

/**
 * パスキー（WebAuthn）の検証を、Spring Security 6.4 の既定（{@link Webauthn4JRelyingPartyOperations}）より強くする（docs/harness.md §7.11）。
 * <ul>
 *   <li>UV（本人の確認：生体・PIN）を、登録でも認証でも必須にする（既定は preferred で、UV の無い応答も通る）</li>
 *   <li>attestation を求めない（{@code none}。既定は direct。認証器の機種で絞らない＝§7.11 Q3）</li>
 *   <li>challenge に期限を付ける（既定はオプションに timeout を書くだけで、サーバは期限を確かめない）。
 *       challenge の先頭 8 バイトに発行した時刻を入れ、検証の前に {@link #CHALLENGE_LIFETIME} を過ぎていないかを見る。
 *       比べる challenge はサーバのセッションに置いたオプションのもの（利用者は書き換えられない）なので、時刻を別に保存しなくてよい</li>
 * </ul>
 * challenge を1回で消すのは Spring のフィルタ（読み出した時点でセッションから消す）に任せている。
 */
public final class PasskeyRelyingPartyOperations implements WebAuthnRelyingPartyOperations {

    /** challenge の寿命。オプションの timeout にも同じ値を書く（ブラウザが待つ時間と揃える） */
    public static final Duration CHALLENGE_LIFETIME = Duration.ofMinutes(5);

    private static final int TIME_BYTES = Long.BYTES;
    private static final int RANDOM_BYTES = 32;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final WebAuthnRelyingPartyOperations delegate;
    private final Clock clock;

    PasskeyRelyingPartyOperations(WebAuthnRelyingPartyOperations delegate, Clock clock) {
        this.delegate = delegate;
        this.clock = clock;
    }

    public static PasskeyRelyingPartyOperations create(PublicKeyCredentialUserEntityRepository userEntities,
            UserCredentialRepository userCredentials, WebAuthnRelyingParty relyingParty, String rpName, Clock clock) {
        Webauthn4JRelyingPartyOperations operations = new Webauthn4JRelyingPartyOperations(userEntities, userCredentials,
                PublicKeyCredentialRpEntity.builder().id(relyingParty.id()).name(rpName).build(),
                Set.of(relyingParty.origin()));
        operations.setCustomizeCreationOptions((options) -> options
                .attestation(AttestationConveyancePreference.NONE)
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                        .userVerification(UserVerificationRequirement.REQUIRED)
                        .residentKey(ResidentKeyRequirement.REQUIRED)
                        .build())
                .challenge(newChallenge(clock))
                .timeout(CHALLENGE_LIFETIME));
        operations.setCustomizeRequestOptions((options) -> options
                .userVerification(UserVerificationRequirement.REQUIRED)
                .challenge(newChallenge(clock))
                .timeout(CHALLENGE_LIFETIME));
        return new PasskeyRelyingPartyOperations(operations, clock);
    }

    @Override
    public PublicKeyCredentialCreationOptions createPublicKeyCredentialCreationOptions(
            PublicKeyCredentialCreationOptionsRequest request) {
        return delegate.createPublicKeyCredentialCreationOptions(request);
    }

    @Override
    public CredentialRecord registerCredential(RelyingPartyRegistrationRequest request) {
        requireFresh(request.getCreationOptions().getChallenge());
        return delegate.registerCredential(request);
    }

    @Override
    public PublicKeyCredentialRequestOptions createCredentialRequestOptions(PublicKeyCredentialRequestOptionsRequest request) {
        return delegate.createCredentialRequestOptions(request);
    }

    @Override
    public PublicKeyCredentialUserEntity authenticate(RelyingPartyAuthenticationRequest request) {
        requireFresh(request.getRequestOptions().getChallenge());
        return delegate.authenticate(request);
    }

    /** 発行した時刻（ミリ秒）8 バイト＋乱数 32 バイト */
    static Bytes newChallenge(Clock clock) {
        byte[] random = new byte[RANDOM_BYTES];
        RANDOM.nextBytes(random);
        return new Bytes(ByteBuffer.allocate(TIME_BYTES + RANDOM_BYTES)
                .putLong(clock.millis())
                .put(random)
                .array());
    }

    private void requireFresh(Bytes challenge) {
        byte[] bytes = challenge.getBytes();
        if (bytes.length != TIME_BYTES + RANDOM_BYTES) {
            throw new IllegalArgumentException("Unexpected challenge format");
        }
        Instant issued = Instant.ofEpochMilli(ByteBuffer.wrap(bytes, 0, TIME_BYTES).getLong());
        Instant now = Instant.ofEpochMilli(clock.millis()); // 発行した時刻と同じミリ秒の精度で比べる
        if (issued.isAfter(now) || Duration.between(issued, now).compareTo(CHALLENGE_LIFETIME) > 0) {
            throw new IllegalArgumentException("The challenge has expired");
        }
    }
}
