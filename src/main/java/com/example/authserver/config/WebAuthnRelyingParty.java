package com.example.authserver.config;

import java.net.URI;

/**
 * パスキー（WebAuthn）の RP ID と origin を、発行者（issuer）から作る（docs/harness.md §7.10・PR #16 の Q1＝案A）。
 * ログイン画面と issuer は同じホストにあるので、設定を issuer の1つに寄せて食い違わないようにする。
 * issuer は起動のときに形を確かめ済み（{@link AuthorizationServerConfig#requireValidIssuer}：絶対 URL・パスなし）。
 *
 * @param id     RP ID（issuer のホスト。ポートは入れない＝WebAuthn の RP ID はドメインだけ。IP アドレスのホストでは作れるが、ブラウザが拒む）
 * @param origin 許す origin（issuer のスキーム・ホスト・ポート。既定のポートは書かない＝ブラウザが送る origin と同じ形）
 */
public record WebAuthnRelyingParty(String id, String origin) {

    public static WebAuthnRelyingParty fromIssuer(String issuer) {
        URI uri = URI.create(issuer);
        String host = uri.getHost();
        String id = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
        int port = uri.getPort();
        boolean defaultPort = port == -1 || ("https".equals(uri.getScheme()) && port == 443)
                || ("http".equals(uri.getScheme()) && port == 80);
        String origin = uri.getScheme() + "://" + host + (defaultPort ? "" : ":" + port);
        return new WebAuthnRelyingParty(id, origin);
    }

    /** RP ID が IP アドレスか。WebAuthn の RP ID はドメイン名だけで、ブラウザは IP アドレスを拒む（Chromium で確かめた。§7.10）。 */
    public boolean idIsIpAddress() {
        return id.contains(":") || id.matches("[0-9]+(\\.[0-9]+){3}");
    }
}
