package com.example.authserver.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * テスト用のソフトウェアの認証器（ES256・attestation は none）。WebAuthn Level 3 の形で登録（attestationObject）と
 * 認証（authenticatorData＋署名）の応答を作る。{@link Response} で1か所ずつ壊し、サーバが断るかを確かめる（docs/harness.md §7.11）。
 */
final class SoftwareAuthenticator {

    static final int UP = 0x01;
    static final int UV = 0x04;
    static final int BE = 0x08;
    static final int BS = 0x10;
    private static final int AT = 0x40;

    static final String ORIGIN = "http://localhost";
    static final String RP_ID = "localhost";

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private final KeyPair keys;
    private final byte[] credentialId = new byte[32];
    private long signCount;

    SoftwareAuthenticator() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            this.keys = generator.generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
        new SecureRandom().nextBytes(credentialId);
    }

    /** 応答の作り方。既定は正しい応答。with… で1か所だけ変える */
    record Response(String type, String origin, String rpId, int flags, String challenge, boolean breakSignature) {

        static Response registration() {
            return new Response("webauthn.create", ORIGIN, RP_ID, UP | UV | BE, null, false);
        }

        static Response assertion() {
            return new Response("webauthn.get", ORIGIN, RP_ID, UP | UV | BE, null, false);
        }

        Response withType(String value) {
            return new Response(value, origin, rpId, flags, challenge, breakSignature);
        }

        Response withOrigin(String value) {
            return new Response(type, value, rpId, flags, challenge, breakSignature);
        }

        Response withRpId(String value) {
            return new Response(type, origin, value, flags, challenge, breakSignature);
        }

        Response withFlags(int value) {
            return new Response(type, origin, rpId, value, challenge, breakSignature);
        }

        /** サーバが出したものと違う challenge を clientDataJSON に入れる */
        Response withChallenge(String value) {
            return new Response(type, origin, rpId, flags, value, breakSignature);
        }

        Response withBrokenSignature() {
            return new Response(type, origin, rpId, flags, challenge, true);
        }
    }

    byte[] credentialId() {
        return credentialId.clone();
    }

    /** /webauthn/register に送る本文 */
    String registration(String challenge, Response response) throws Exception {
        byte[] clientData = clientData(response, challenge);
        byte[] coseKey = new ObjectConverter().getCborConverter()
                .writeValueAsBytes(EC2COSEKey.create((ECPublicKey) keys.getPublic(), COSEAlgorithmIdentifier.ES256));
        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.write(authDataHead(response, AT, 0));
        authData.write(new byte[16]); // AAGUID（none では 0）
        authData.write(ByteBuffer.allocate(2).putShort((short) credentialId.length).array());
        authData.write(credentialId);
        authData.write(coseKey);
        Map<String, Object> attestation = new LinkedHashMap<>();
        attestation.put("fmt", "none");
        attestation.put("attStmt", Map.of());
        attestation.put("authData", authData.toByteArray());
        byte[] attestationObject = new CBORMapper().writeValueAsBytes(attestation);

        ObjectNode body = JSON.createObjectNode();
        ObjectNode credential = body.putObject("publicKey").put("label", "test key").putObject("credential");
        credential.put("id", B64URL.encodeToString(credentialId)).put("rawId", B64URL.encodeToString(credentialId))
                .put("type", "public-key").put("authenticatorAttachment", "platform");
        credential.putObject("clientExtensionResults");
        ObjectNode r = credential.putObject("response");
        r.put("attestationObject", B64URL.encodeToString(attestationObject))
                .put("clientDataJSON", B64URL.encodeToString(clientData));
        r.putArray("transports").add("internal");
        return JSON.writeValueAsString(body);
    }

    /** /login/webauthn に送る本文。送るたびに署名カウンタを1つ進める */
    String assertion(String challenge, String userHandle, Response response) throws Exception {
        signCount++;
        byte[] clientData = clientData(response, challenge);
        byte[] authData = authDataHead(response, 0, signCount);
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(keys.getPrivate());
        signer.update(authData);
        signer.update(sha256(clientData));
        byte[] signature = signer.sign();
        if (response.breakSignature()) {
            signature[signature.length - 1] ^= 0x01;
        }

        ObjectNode body = JSON.createObjectNode();
        body.put("id", B64URL.encodeToString(credentialId)).put("rawId", B64URL.encodeToString(credentialId))
                .put("type", "public-key").put("authenticatorAttachment", "platform");
        body.putObject("clientExtensionResults");
        body.putObject("response")
                .put("authenticatorData", B64URL.encodeToString(authData))
                .put("clientDataJSON", B64URL.encodeToString(clientData))
                .put("signature", B64URL.encodeToString(signature))
                .put("userHandle", userHandle);
        return JSON.writeValueAsString(body);
    }

    private static byte[] clientData(Response response, String challenge) throws Exception {
        ObjectNode clientData = JSON.createObjectNode()
                .put("type", response.type())
                .put("challenge", response.challenge() != null ? response.challenge() : challenge)
                .put("origin", response.origin())
                .put("crossOrigin", false);
        return JSON.writeValueAsBytes(clientData);
    }

    private static byte[] authDataHead(Response response, int extraFlags, long count) throws Exception {
        return ByteBuffer.allocate(37)
                .put(sha256(response.rpId().getBytes(StandardCharsets.UTF_8)))
                .put((byte) (response.flags() | extraFlags))
                .putInt((int) count)
                .array();
    }

    private static byte[] sha256(byte[] value) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(value);
    }
}
