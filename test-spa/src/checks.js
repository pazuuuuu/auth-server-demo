/**
 * oidc-client-ts が確かめないことを、ここで確かめる（docs/test-rp.md §5）。
 * ライブラリは ID トークンの sub と nonce しか見ない（iss・aud・exp・認可の応答の iss は見ない）。
 * このテスト用 RP は「サーバーを直したときの試し場」なので、サーバーが返すべきものを返しているかを落とさずに見る。
 * 署名は確かめない（トークンの窓口から TLS で直接受け取る ID トークンは、署名の代わりに TLS の相手で確かめてよい＝OpenID Connect Core 1.0 §3.1.3.7）。
 * 手元の既定 http://localhost:8080 は TLS が無いが、loopback なので通り道が PC の外に出ない。https でない認可サーバを PC の外に置くときは、この前提が崩れる。
 */

/** JWT の中身（payload）を読む。表示と確かめのためだけ。 */
export function decodeJwtPayload(jwt) {
  const part = String(jwt ?? "").split(".")[1];
  if (!part) {
    throw new Error("JWT の形ではない");
  }
  const base64 = part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "=");
  const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

/** OpenID Connect Core 1.0 §3.1.3.7 の iss・aud・azp・exp・sub。問題の一覧を返す（空なら問題なし）。 */
export function idTokenProblems(claims, { issuer, clientId, nowSeconds }) {
  const problems = [];
  if (claims.iss !== issuer) {
    problems.push(`iss が発行者と違う（${claims.iss}）`);
  }
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(clientId)) {
    problems.push(`aud にこのクライアントが無い（${aud.join(", ")}）`);
  }
  if (aud.length > 1 && claims.azp === undefined) {
    problems.push("aud が複数なのに azp が無い");
  }
  if (claims.azp !== undefined && claims.azp !== clientId) {
    problems.push(`azp がこのクライアントでない（${claims.azp}）`);
  }
  if (typeof claims.exp !== "number" || claims.exp <= nowSeconds) {
    problems.push("期限（exp）が切れているか無い");
  }
  if (!claims.sub) {
    problems.push("sub が無い");
  }
  return problems;
}

/**
 * 認可の応答の iss（RFC 9207）。メタデータで対応を示すサーバーからの応答に iss が無い・違うなら受け取らない（§2.4）。
 * 問題があれば文、無ければ null。
 */
export function authorizationResponseIssuerProblem(url, issuer) {
  const iss = new URL(url).searchParams.get("iss");
  if (iss === null) {
    return "認可の応答に iss が無い";
  }
  if (iss !== issuer) {
    return `認可の応答の iss が発行者と違う（${iss}）`;
  }
  return null;
}
