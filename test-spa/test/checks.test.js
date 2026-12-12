import { describe, expect, it } from "vitest";
import { authorizationResponseIssuerProblem, decodeJwtPayload, idTokenProblems } from "../src/checks.js";
import { ISSUER, ORIGIN, fakeJwt } from "./helpers.js";

const NOW = 1_800_000_000;
const ok = { iss: ISSUER, aud: ["spa-client"], azp: "spa-client", sub: "user", exp: NOW + 60, iat: NOW };
const problems = (claims) => idTokenProblems(claims, { issuer: ISSUER, clientId: "spa-client", nowSeconds: NOW });

describe("ID トークンの確かめ（OpenID Connect Core 1.0 §3.1.3.7）", () => {
  it("発行者・宛先・期限・sub が正しければ通す", () => {
    expect(problems(ok)).toEqual([]);
    expect(problems({ ...ok, aud: "spa-client", azp: undefined })).toEqual([]);
  });

  it("発行者が違えば受け取らない", () => {
    expect(problems({ ...ok, iss: "http://127.0.0.1:8080" })).toHaveLength(1);
  });

  it("宛先にこのクライアントが無ければ受け取らない", () => {
    expect(problems({ ...ok, aud: ["oidc-client"], azp: "oidc-client" }).length).toBeGreaterThan(0);
    expect(problems({ ...ok, aud: ["spa-client", "other"], azp: "other" })).toHaveLength(1);
    expect(problems({ ...ok, aud: ["spa-client", "other"], azp: undefined })).toHaveLength(1);
  });

  it("azp があればこのクライアントでなければ受け取らない（aud が1つでも）", () => {
    expect(problems({ ...ok, aud: "spa-client", azp: "oidc-client" })).toHaveLength(1);
  });

  it("期限が切れているか無ければ受け取らない", () => {
    expect(problems({ ...ok, exp: NOW })).toHaveLength(1);
    expect(problems({ ...ok, exp: undefined })).toHaveLength(1);
  });

  it("sub が無ければ受け取らない", () => {
    expect(problems({ ...ok, sub: "" })).toHaveLength(1);
  });

  it("JWT の中身を UTF-8 で読む", () => {
    expect(decodeJwtPayload(fakeJwt({ sub: "user", name: "テスト" })).name).toBe("テスト");
    expect(() => decodeJwtPayload("not-a-jwt")).toThrow();
  });
});

describe("認可の応答の iss（RFC 9207）", () => {
  it("発行者と同じ iss なら通す", () => {
    expect(authorizationResponseIssuerProblem(`${ORIGIN}/callback?code=c&state=s&iss=${encodeURIComponent(ISSUER)}`, ISSUER)).toBeNull();
  });

  it("iss が無いか違えば受け取らない", () => {
    expect(authorizationResponseIssuerProblem(`${ORIGIN}/callback?code=c&state=s`, ISSUER)).not.toBeNull();
    expect(authorizationResponseIssuerProblem(`${ORIGIN}/callback?code=c&state=s&iss=https%3A%2F%2Fevil.example`, ISSUER)).not.toBeNull();
  });
});
