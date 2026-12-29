package com.example.authserver.config;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * ID トークン・アクセストークンの署名鍵（docs/SLO.md §7・SLO-5b）。
 *
 * <p>以前は起動ごとに RSA 鍵を作り直していたため、再起動すると発行済みの ID トークンを RP が検証できなかった。
 * いまは環境変数の PEM から読み、{@code kid} は鍵の SHA-256 サムプリント（RFC 7638）にする＝同じ鍵なら再起動しても {@code kid} が変わらない。</p>
 *
 * <ul>
 *   <li>{@code current}：署名に使う鍵（秘密鍵つき）。JWKS には公開鍵だけが出る</li>
 *   <li>{@code previous}：ローテーション中の旧鍵（公開鍵だけ）。JWKS に並べ、旧鍵で署名済みのトークンを検証できるようにする</li>
 * </ul>
 */
public final class SigningKeys {

    static final int MIN_RSA_BITS = 2048;

    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN ([A-Z ]+)-----([A-Za-z0-9+/=\\s]+)-----END \\1-----");

    private final RSAKey current;
    private final List<RSAKey> previous;

    private SigningKeys(RSAKey current, List<RSAKey> previous) {
        this.current = current;
        this.previous = List.copyOf(previous);
    }

    /**
     * @param signingKeyPem      PKCS#8 の RSA 秘密鍵（{@code BEGIN PRIVATE KEY}）。空なら {@code allowEphemeral} のときだけ鍵を作る
     * @param previousPublicPems 旧鍵の公開鍵（{@code BEGIN PUBLIC KEY}）を0個以上。空でよい
     * @param allowEphemeral     鍵が無いとき起動ごとの鍵で動かしてよいか（dev・テストだけ true）
     */
    public static SigningKeys load(String signingKeyPem, String previousPublicPems, boolean allowEphemeral) {
        RSAKey current;
        if (signingKeyPem == null || signingKeyPem.isBlank()) {
            if (!allowEphemeral) {
                throw new IllegalStateException("JWT_SIGNING_KEY must be set to a PKCS#8 RSA private key (PEM, at least "
                        + MIN_RSA_BITS + " bits). See .env.example");
            }
            current = generate();
        } else {
            List<byte[]> blocks = pemBlocks(signingKeyPem, "PRIVATE KEY", "JWT_SIGNING_KEY");
            if (blocks.size() != 1) {
                throw new IllegalStateException("JWT_SIGNING_KEY must contain exactly one PKCS#8 private key (BEGIN PRIVATE KEY)");
            }
            current = fromPrivateKey(blocks.get(0));
        }
        List<RSAKey> previous = new ArrayList<>();
        if (previousPublicPems != null && !previousPublicPems.isBlank()) {
            for (byte[] der : pemBlocks(previousPublicPems, "PUBLIC KEY", "JWT_PREVIOUS_PUBLIC_KEYS")) {
                RSAKey key = fromPublicKey(der);
                if (!key.getKeyID().equals(current.getKeyID())) {
                    previous.add(key);
                }
            }
        }
        return new SigningKeys(current, previous);
    }

    /** 署名に使う鍵だけの集合（エンコーダに渡す。旧鍵で署名しないように分ける）。 */
    public JWKSet signingSet() {
        return new JWKSet(current);
    }

    /** JWKS に出す集合（今の鍵と旧鍵）。秘密鍵は {@code /oauth2/jwks} では公開鍵だけに変換される。 */
    public JWKSet publishedSet() {
        List<JWK> keys = new ArrayList<>();
        keys.add(current);
        keys.addAll(previous);
        return new JWKSet(keys);
    }

    public String currentKeyId() {
        return current.getKeyID();
    }

    private static RSAKey fromPrivateKey(byte[] der) {
        try {
            KeyFactory factory = KeyFactory.getInstance("RSA");
            if (!(factory.generatePrivate(new PKCS8EncodedKeySpec(der)) instanceof RSAPrivateCrtKey priv)) {
                throw new IllegalStateException("JWT_SIGNING_KEY must be an RSA private key with CRT parameters");
            }
            RSAPublicKey pub = (RSAPublicKey) factory.generatePublic(
                    new RSAPublicKeySpec(priv.getModulus(), priv.getPublicExponent()));
            requireStrength(pub);
            return new RSAKey.Builder(pub).privateKey(priv).keyIDFromThumbprint().build();
        } catch (GeneralSecurityException | JOSEException | ClassCastException ex) {
            throw new IllegalStateException("JWT_SIGNING_KEY is not a valid PKCS#8 RSA private key", ex);
        }
    }

    private static RSAKey fromPublicKey(byte[] der) {
        try {
            RSAPublicKey pub = (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
            requireStrength(pub);
            return new RSAKey.Builder(pub).keyIDFromThumbprint().build();
        } catch (GeneralSecurityException | JOSEException | ClassCastException ex) {
            throw new IllegalStateException("JWT_PREVIOUS_PUBLIC_KEYS contains an invalid RSA public key", ex);
        }
    }

    private static RSAKey generate() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(MIN_RSA_BITS);
            KeyPair pair = generator.generateKeyPair();
            return new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                    .privateKey(pair.getPrivate()).keyIDFromThumbprint().build();
        } catch (GeneralSecurityException | JOSEException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static void requireStrength(RSAPublicKey key) {
        if (key.getModulus().bitLength() < MIN_RSA_BITS) {
            throw new IllegalStateException("RSA signing keys must be at least " + MIN_RSA_BITS + " bits");
        }
    }

    /** 環境変数に1行で入れられるよう、文字どおりの {@code \n} も改行として読む。 */
    static List<byte[]> pemBlocks(String text, String type) {
        return pemBlocks(text, type, "PEM");
    }

    /**
     * {@code name} は、見つからないときのメッセージに出す設定の名前（環境変数の名前）。
     * 見つからないときは、何が違うか（BEGIN・END の行が無い・ASCII でない文字・base64 でない文字）を添える。値そのものは出さない。
     */
    static List<byte[]> pemBlocks(String text, String type, String name) {
        String normalized = text.replace("\\n", "\n");
        Matcher m = PEM.matcher(normalized);
        List<byte[]> blocks = new ArrayList<>();
        while (m.find()) {
            if (!type.equals(m.group(1))) {
                throw new IllegalStateException(name + ": expected PEM type " + type + " but found " + m.group(1)
                        + convertHint(type, m.group(1)));
            }
            blocks.add(Base64.getMimeDecoder().decode(m.group(2)));
        }
        if (blocks.isEmpty()) {
            throw new IllegalStateException(name + ": no PEM block of type " + type + " found" + pemHints(normalized, type)
                    + ". Copy the key straight from the terminal, not through a text editor (docs/deploy.md §3)");
        }
        return blocks;
    }

    /**
     * 形が崩れた PEM の、ありがちな崩れ方（docs/deploy.md §3・2026-12-29 に Render で起きた）。値の中身は返さない。
     * メモのアプリが {@code -} を長いダッシュに変える／最初か最後の行が欠ける／クリップボードが別の文字で上書きされる。
     */
    static String pemHints(String normalized, String type) {
        List<String> hints = new ArrayList<>();
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        // 型名まで含めて見る。裸の BEGIN・END だと、base64 の本体に偶然ある並びに当たる（本体に空白は入らない）
        if (!normalized.contains(begin)) {
            hints.add(normalized.contains("BEGIN " + type) ? "the line " + begin + " is altered (it needs five ASCII hyphens on each side)"
                    : "the first line " + begin + " is missing (the value may not be the key at all)");
        }
        if (!normalized.contains(end)) {
            hints.add(normalized.contains("END " + type) ? "the line " + end + " is altered (it needs five ASCII hyphens on each side)"
                    : "the last line " + end + " is missing");
        }
        if (normalized.chars().anyMatch((c) -> c > 0x7E)) {
            hints.add("it contains non-ASCII characters (an editor may have replaced hyphens or quotes)");
        }
        int from = normalized.indexOf(begin);
        int to = normalized.indexOf(end);
        if (from >= 0 && to > from && !normalized.substring(from + begin.length(), to).matches("[A-Za-z0-9+/=\\s]*")) {
            hints.add("there are characters other than base64 between the BEGIN and END lines");
        }
        return hints.isEmpty() ? "" : ": " + String.join("; ", hints);
    }

    /** 正しい形のまま種類だけ違う、ありがちな取り違えに、変換のコマンドを添える。 */
    static String convertHint(String expected, String found) {
        if (!"PRIVATE KEY".equals(expected)) {
            return "";
        }
        if ("RSA PRIVATE KEY".equals(found)) {
            return ". Convert the PKCS#1 key to PKCS#8: openssl pkcs8 -topk8 -nocrypt -in key.pem -out signing-key.pem";
        }
        if ("ENCRYPTED PRIVATE KEY".equals(found)) {
            return ". Decrypt it to an unencrypted PKCS#8 key: openssl pkcs8 -in key.pem -out signing-key.pem";
        }
        return "";
    }
}
