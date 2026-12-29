package com.example.authserver.config;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * 署名鍵の読み込み（docs/SLO.md §7・SLO-5b）。再起動しても同じ鍵・同じ kid になること、弱い鍵や鍵なしでは起動しないことを確かめる。
 */
class SigningKeysTest {

    @Test
    void 同じPEMなら再起動してもkidが変わらない() throws Exception {
        String pem = privatePem(generate(2048));

        String first = SigningKeys.load(pem, "", false).currentKeyId();
        String second = SigningKeys.load(pem, "", false).currentKeyId();

        assertThat(first).isNotBlank().isEqualTo(second);
    }

    @Test
    void 署名には今の鍵だけを使い旧鍵は公開鍵としてJWKSに並べる() throws Exception {
        KeyPair current = generate(2048);
        KeyPair old = generate(2048);

        SigningKeys keys = SigningKeys.load(privatePem(current), publicPem(old), false);

        JWKSet signing = keys.signingSet();
        assertThat(signing.getKeys()).hasSize(1);
        assertThat(signing.getKeys().get(0).isPrivate()).isTrue();
        assertThat(signing.getKeys().get(0).getKeyID()).isEqualTo(keys.currentKeyId());

        JWKSet published = keys.publishedSet().toPublicJWKSet();
        assertThat(published.getKeys()).hasSize(2).noneMatch(JWK::isPrivate);
        assertThat(published.getKeys()).extracting(JWK::getKeyID).contains(keys.currentKeyId());
    }

    @Test
    void 今の鍵と同じ公開鍵を旧鍵に入れても重複させない() throws Exception {
        KeyPair current = generate(2048);

        SigningKeys keys = SigningKeys.load(privatePem(current), publicPem(current), false);

        assertThat(keys.publishedSet().getKeys()).hasSize(1);
    }

    @Test
    void 環境変数に1行で入れた改行も読める() throws Exception {
        String pem = privatePem(generate(2048));
        String oneLine = pem.replace("\n", "\\n");

        assertThat(SigningKeys.load(oneLine, "", false).currentKeyId())
                .isEqualTo(SigningKeys.load(pem, "", false).currentKeyId());
    }

    @Test
    void 鍵が無ければ本番では起動しない() {
        assertThatThrownBy(() -> SigningKeys.load("", "", false)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> SigningKeys.load(null, null, false)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void 開発用に許したときだけ起動ごとの鍵で動く() {
        SigningKeys a = SigningKeys.load("", "", true);
        SigningKeys b = SigningKeys.load("", "", true);

        assertThat(a.currentKeyId()).isNotEqualTo(b.currentKeyId());
    }

    @Test
    void 弱い鍵や種類違いのPEMでは起動しない() throws Exception {
        KeyPair weak = generate(1024);
        KeyPair ok = generate(2048);

        assertThatThrownBy(() -> SigningKeys.load(privatePem(weak), "", false)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> SigningKeys.load(privatePem(ok), publicPem(weak), false)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> SigningKeys.load(publicPem(ok), "", false)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> SigningKeys.load(privatePem(ok) + privatePem(ok), "", false)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> SigningKeys.load("not a pem", "", false)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void 形が崩れた鍵では何が違うかを添えて起動しない_値は出さない() throws Exception {
        String pem = privatePem(generate(2048));
        String body = pem.split("\n")[1];

        // メモのアプリが - を長いダッシュに変えた
        assertThatThrownBy(() -> SigningKeys.load(pem.replace("-----", "—--"), "", false))
                .hasMessageStartingWith("JWT_SIGNING_KEY: no PEM block").hasMessageContaining("is altered")
                .hasMessageContaining("non-ASCII").hasMessageNotContaining(body)
                .satisfies(SigningKeysTest::hasNoKeyMaterial);
        // 最初の行が欠けた
        assertThatThrownBy(() -> SigningKeys.load(pem.substring(pem.indexOf('\n') + 1), "", false))
                .hasMessageContaining("the first line -----BEGIN PRIVATE KEY----- is missing").hasMessageNotContaining(body)
                .satisfies(SigningKeysTest::hasNoKeyMaterial);
        // 最後の行が欠けた
        assertThatThrownBy(() -> SigningKeys.load(pem.substring(0, pem.indexOf("-----END")), "", false))
                .hasMessageContaining("the last line -----END PRIVATE KEY----- is missing").hasMessageNotContaining(body)
                .satisfies(SigningKeysTest::hasNoKeyMaterial);
        // クリップボードが別の文字で上書きされた（鍵ではない）
        assertThatThrownBy(() -> SigningKeys.load("pbpaste | tail -c 30", "", false))
                .hasMessageContaining("may not be the key at all").hasMessageContaining("is missing");
        // BEGIN と END の間に base64 でない文字が入った
        assertThatThrownBy(() -> SigningKeys.load(pem.replace(body, body.substring(0, 10) + "\\r" + body.substring(10)), "", false))
                .hasMessageContaining("other than base64").hasMessageNotContaining(body)
                .satisfies(SigningKeysTest::hasNoKeyMaterial);
        // 本体に END という並びがあっても、END の行が欠けたなら「欠けた」と言う（2026-12-29 reviewer R1）
        assertThatThrownBy(() -> SigningKeys.load("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCENDKcwggSjAgEAAoIBAQC\n", "", false))
                .hasMessageContaining("the last line -----END PRIVATE KEY----- is missing").hasMessageNotContaining("is altered")
                .satisfies(SigningKeysTest::hasNoKeyMaterial);
        // 旧鍵の公開鍵も、どの設定かを名前で示す
        assertThatThrownBy(() -> SigningKeys.load(pem, "not a pem", false)).hasMessageStartingWith("JWT_PREVIOUS_PUBLIC_KEYS: ");
    }

    @Test
    void 種類違いの鍵では設定の名前と変換のコマンドを添える() {
        // ダミーの本体は、見張りのしきい値（16文字）より十分長くしておく（短いと漏れても hasNoKeyMaterial が黙る）
        String pkcs1 = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV2\n-----END RSA PRIVATE KEY-----\n";
        String encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQIq2pOjuYk\n-----END ENCRYPTED PRIVATE KEY-----\n";

        assertThatThrownBy(() -> SigningKeys.load(pkcs1, "", false))
                .hasMessageStartingWith("JWT_SIGNING_KEY: expected PEM type PRIVATE KEY but found RSA PRIVATE KEY")
                .hasMessageContaining("openssl pkcs8 -topk8 -nocrypt").satisfies(SigningKeysTest::hasNoKeyMaterial);
        assertThatThrownBy(() -> SigningKeys.load(encrypted, "", false))
                .hasMessageContaining("found ENCRYPTED PRIVATE KEY").hasMessageContaining("openssl pkcs8 -in")
                .satisfies(SigningKeysTest::hasNoKeyMaterial);
    }

    /** メッセージに鍵の一部らしい base64 の並び（16文字以上）が無い。固定の文言・設定の名前・コマンドは16文字に届かない。 */
    private static void hasNoKeyMaterial(Throwable ex) {
        assertThat(ex.getMessage()).doesNotContainPattern("[A-Za-z0-9+/]{16,}");
    }

    private static KeyPair generate(int bits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits);
        return generator.generateKeyPair();
    }

    private static String privatePem(KeyPair pair) {
        return pem("PRIVATE KEY", pair.getPrivate().getEncoded());
    }

    private static String publicPem(KeyPair pair) {
        return pem("PUBLIC KEY", pair.getPublic().getEncoded());
    }

    private static String pem(String type, byte[] der) {
        String body = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der);
        return "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n";
    }
}
