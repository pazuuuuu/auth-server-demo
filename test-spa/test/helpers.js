/** テスト用に JWT の形を作る（署名は空。SPA は署名を確かめない＝src/checks.js）。 */
export function fakeJwt(claims) {
  const encode = (o) => btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(o))))
    .replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
  return `${encode({ alg: "none" })}.${encode(claims)}.`;
}

export const ISSUER = "http://localhost:8080";
export const ORIGIN = "http://127.0.0.1:9100";

/** ネットワークに出ないよう、メタデータを渡す（ディスカバリを取りに行かない）。 */
export const METADATA = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/oauth2/authorize`,
  token_endpoint: `${ISSUER}/oauth2/token`,
  userinfo_endpoint: `${ISSUER}/userinfo`,
  end_session_endpoint: `${ISSUER}/connect/logout`,
  jwks_uri: `${ISSUER}/oauth2/jwks`,
};
