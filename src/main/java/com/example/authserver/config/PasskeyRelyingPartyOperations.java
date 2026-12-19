package com.example.authserver.config;

import org.springframework.security.web.webauthn.api.AttestationConveyancePreference;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialRequestOptionsRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.RelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.security.web.webauthn.management.Webauthn4JRelyingPartyOperations;

import com.webauthn4j.converter.exception.DataConversionException;
import com.webauthn4j.verifier.exception.VerificationException;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.function.UnaryOperator;

/**
 * パスキー（WebAuthn）の検証を、Spring Security 6.4 の既定（{@link Webauthn4JRelyingPartyOperations}）より強くする（docs/harness.md §7.11）。
 * <ul>
 *   <li>UV（本人の確認：生体・PIN）は Spring の既定（preferred）のまま。必須にはしない（§7.11 Q5）</li>
 *   <li>attestation を求めない（{@code none}。既定は direct。認証器の機種で絞らない＝§7.11 Q3）</li>
 *   <li>challenge に期限を付ける（既定はオプションに timeout を書くだけで、サーバは期限を確かめない）。
 *       challenge の先頭 8 バイトに発行した時刻を入れ、検証の前に {@link #CHALLENGE_LIFETIME} を過ぎていないかを見る。
 *       比べる challenge はサーバのセッションに置いたオプションのもの（利用者は書き換えられない）なので、時刻を別に保存しなくてよい</li>
 *   <li>登録の検証の失敗（応答が検証に通らない・読めない・項目が欠けている・登録済み・期限切れ）は {@link PasskeyRegistrationRejectedException} に包む。
 *       Spring の登録のフィルタはこれを捕まえないため、{@code PasskeyRegistrationRejectedFilter} が 400 にする（docs/harness.md §7.18）</li>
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
    private final UserCredentialRepository userCredentials;
    private final Clock clock;
    private final UnaryOperator<String> displayNameOf;

    PasskeyRelyingPartyOperations(WebAuthnRelyingPartyOperations delegate, UserCredentialRepository userCredentials, Clock clock) {
        this(delegate, userCredentials, clock, UnaryOperator.identity());
    }

    PasskeyRelyingPartyOperations(WebAuthnRelyingPartyOperations delegate, UserCredentialRepository userCredentials, Clock clock,
            UnaryOperator<String> displayNameOf) {
        this.delegate = delegate;
        this.userCredentials = userCredentials;
        this.clock = clock;
        this.displayNameOf = displayNameOf;
    }

    /**
     * @param displayNameOf 利用者の名前（内部 ID）から、端末のパスキーの一覧に出す名前（利用者名）を返す
     */
    public static PasskeyRelyingPartyOperations create(PublicKeyCredentialUserEntityRepository userEntities,
            UserCredentialRepository userCredentials, WebAuthnRelyingParty relyingParty, String rpName, Clock clock,
            UnaryOperator<String> displayNameOf) {
        Webauthn4JRelyingPartyOperations operations = new Webauthn4JRelyingPartyOperations(userEntities, userCredentials,
                PublicKeyCredentialRpEntity.builder().id(relyingParty.id()).name(rpName).build(),
                Set.of(relyingParty.origin()));
        operations.setCustomizeCreationOptions((options) -> options
                .attestation(AttestationConveyancePreference.NONE)
                .challenge(newChallenge(clock))
                .timeout(CHALLENGE_LIFETIME));
        operations.setCustomizeRequestOptions((options) -> options
                .challenge(newChallenge(clock))
                .timeout(CHALLENGE_LIFETIME));
        return new PasskeyRelyingPartyOperations(operations, userCredentials, clock, displayNameOf);
    }

    @Override
    public PublicKeyCredentialCreationOptions createPublicKeyCredentialCreationOptions(
            PublicKeyCredentialCreationOptionsRequest request) {
        return withDisplayName(delegate.createPublicKeyCredentialCreationOptions(request));
    }

    /**
     * ブラウザに渡す user の name・displayName だけを利用者名にする（docs/harness.md §7.14 D4）。user.id（user handle）と、
     * 保存した user_entities（name＝内部 ID）は変えない。登録の検証がオプションから使うのは user.id だけ。
     */
    private PublicKeyCredentialCreationOptions withDisplayName(PublicKeyCredentialCreationOptions options) {
        PublicKeyCredentialUserEntity user = options.getUser();
        String shown = displayNameOf.apply(user.getName());
        return PublicKeyCredentialCreationOptions.builder()
                .rp(options.getRp())
                .user(ImmutablePublicKeyCredentialUserEntity.builder().id(user.getId()).name(shown).displayName(shown).build())
                .challenge(options.getChallenge())
                .pubKeyCredParams(options.getPubKeyCredParams())
                .timeout(options.getTimeout())
                .excludeCredentials(options.getExcludeCredentials())
                .authenticatorSelection(options.getAuthenticatorSelection())
                .attestation(options.getAttestation())
                .extensions(options.getExtensions())
                .build();
    }

    @Override
    public CredentialRecord registerCredential(RelyingPartyRegistrationRequest request) {
        if (!isFresh(request.getCreationOptions().getChallenge())) {
            throw new PasskeyRegistrationRejectedException("The challenge has expired", null);
        }
        rejectIncomplete(request);
        // 登録済みの credentialId は、Spring が検証の前に IllegalArgumentException で断る（500 になる）。先にここで断り、
        // ほかの失敗と同じ 400・同じ本文にする（登録済みかどうかが応答で分からないように＝§7.18）
        if (userCredentials.findByCredentialId(request.getPublicKey().getCredential().getRawId()) != null) {
            throw new PasskeyRegistrationRejectedException("The credential is already registered", null);
        }
        try {
            return delegate.registerCredential(request);
        }
        catch (VerificationException | DataConversionException ex) {
            // 送られてきた応答が検証に通らない・読めない（§7.18）。保存の失敗などサーバ側の例外は包まない
            throw new PasskeyRegistrationRejectedException(ex.getMessage(), ex);
        }
    }

    /** 送られてきた応答に、検証に要る項目（rawId・attestationObject・clientDataJSON）があるか。無いと Spring の中で NPE（500）になる */
    private static void rejectIncomplete(RelyingPartyRegistrationRequest request) {
        RelyingPartyPublicKey publicKey = request.getPublicKey();
        PublicKeyCredential<AuthenticatorAttestationResponse> credential = publicKey == null ? null : publicKey.getCredential();
        AuthenticatorAttestationResponse response = credential == null ? null : credential.getResponse();
        if (response == null || credential.getRawId() == null || response.getAttestationObject() == null
                || response.getClientDataJSON() == null) {
            throw new PasskeyRegistrationRejectedException("The registration response is incomplete", null);
        }
    }

    @Override
    public PublicKeyCredentialRequestOptions createCredentialRequestOptions(PublicKeyCredentialRequestOptionsRequest request) {
        return delegate.createCredentialRequestOptions(request);
    }

    @Override
    public PublicKeyCredentialUserEntity authenticate(RelyingPartyAuthenticationRequest request) {
        if (!isFresh(request.getRequestOptions().getChallenge())) {
            throw new IllegalArgumentException("The challenge has expired");
        }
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

    private boolean isFresh(Bytes challenge) {
        byte[] bytes = challenge.getBytes();
        if (bytes.length != TIME_BYTES + RANDOM_BYTES) {
            throw new IllegalArgumentException("Unexpected challenge format");
        }
        Instant issued = Instant.ofEpochMilli(ByteBuffer.wrap(bytes, 0, TIME_BYTES).getLong());
        Instant now = Instant.ofEpochMilli(clock.millis()); // 発行した時刻と同じミリ秒の精度で比べる
        return !issued.isAfter(now) && Duration.between(issued, now).compareTo(CHALLENGE_LIFETIME) <= 0;
    }
}
