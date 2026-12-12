import { describe, expect, it, vi } from "vitest";
import { handleCallback } from "../src/auth.js";
import { ISSUER, ORIGIN, fakeJwt } from "./helpers.js";

const NOW = 1_800_000_000;
const callbackUrl = (iss) => `${ORIGIN}/callback?code=c&state=s${iss === undefined ? "" : `&iss=${encodeURIComponent(iss)}`}`;

function stubUserManager(idTokenClaims) {
  return {
    signinRedirectCallback: vi.fn(async () => ({ id_token: fakeJwt(idTokenClaims), access_token: "at" })),
    removeUser: vi.fn(async () => {}),
  };
}

const goodClaims = { iss: ISSUER, aud: "spa-client", sub: "user", exp: NOW + 60 };

describe("認可サーバから戻ってきたとき", () => {
  it("確かめが通れば利用者を返す", async () => {
    const userManager = stubUserManager(goodClaims);

    const user = await handleCallback(userManager, callbackUrl(ISSUER), { issuer: ISSUER, nowSeconds: NOW });

    expect(user.access_token).toBe("at");
    expect(userManager.removeUser).not.toHaveBeenCalled();
  });

  it("認可の応答の iss が無いか違えば、コードをトークンに換えない", async () => {
    for (const iss of [undefined, "https://evil.example"]) {
      const userManager = stubUserManager(goodClaims);

      await expect(handleCallback(userManager, callbackUrl(iss), { issuer: ISSUER, nowSeconds: NOW })).rejects.toThrow();
      expect(userManager.signinRedirectCallback).not.toHaveBeenCalled();
    }
  });

  it("ID トークンの宛先が違えば、受け取ったトークンを捨てる", async () => {
    const userManager = stubUserManager({ ...goodClaims, aud: "oidc-client" });

    await expect(handleCallback(userManager, callbackUrl(ISSUER), { issuer: ISSUER, nowSeconds: NOW })).rejects.toThrow(/aud/);
    expect(userManager.removeUser).toHaveBeenCalledOnce();
  });
});
