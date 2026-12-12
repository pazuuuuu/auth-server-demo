import { describe, expect, it, vi } from "vitest";
import { afterEach, beforeEach } from "vitest";
import { OidcClient } from "oidc-client-ts";
import { createUserManager, handleCallback, login } from "../src/auth.js";
import { settings } from "../src/config.js";
import { ISSUER, METADATA, ORIGIN, fakeJwt } from "./helpers.js";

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

  it("ID トークンを読めなくても、受け取ったトークンを捨てる", async () => {
    const userManager = {
      signinRedirectCallback: vi.fn(async () => ({ id_token: "not-a-jwt", access_token: "at" })),
      removeUser: vi.fn(async () => {}),
    };

    await expect(handleCallback(userManager, callbackUrl(ISSUER), { issuer: ISSUER, nowSeconds: NOW })).rejects.toThrow(/読めない/);
    expect(userManager.removeUser).toHaveBeenCalledOnce();
  });
});

describe("nonce", () => {
  it("ログインのたびに、空でない違う nonce を作って渡す", async () => {
    const userManager = { signinRedirect: vi.fn(async () => {}) };

    await login(userManager);
    await login(userManager);

    const [first, second] = userManager.signinRedirect.mock.calls.map(([args]) => args.nonce);
    expect(first).toMatch(/^[0-9a-f-]{36}$/);
    expect(second).toMatch(/^[0-9a-f-]{36}$/);
    expect(first).not.toBe(second);
  });

  describe("ライブラリが照合する（版を上げて振る舞いが変わったら気づく）", () => {
    const oidcSettings = () => settings({ authority: ISSUER, origin: ORIGIN, metadata: METADATA });

    beforeEach(() => window.sessionStorage.clear());
    afterEach(() => vi.unstubAllGlobals());

    /** 認可要求を作り（往復の値を保存させ）、トークンの窓口がその ID トークンを返したことにして戻ってくる。 */
    async function callbackWithIdTokenNonce(idTokenNonce) {
      const request = await new OidcClient(oidcSettings()).createSigninRequest({ nonce: "sent-nonce" });
      vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({
        access_token: "at", token_type: "Bearer", expires_in: 300, scope: "openid profile",
        // exp は今の時刻から作る（ライブラリが将来 exp を見るようになっても、日付で落ちて nonce と読み違えないように）
        id_token: fakeJwt({ iss: ISSUER, aud: "spa-client", sub: "user", exp: Math.floor(Date.now() / 1000) + 300, nonce: idTokenNonce }),
      }), { status: 200, headers: { "Content-Type": "application/json" } })));
      return createUserManager(oidcSettings())
        .signinRedirectCallback(`${ORIGIN}/callback?code=c&state=${request.state.id}&iss=${encodeURIComponent(ISSUER)}`);
    }

    it("送った nonce と同じなら受け取る", async () => {
      expect((await callbackWithIdTokenNonce("sent-nonce")).access_token).toBe("at");
    });

    it("送った nonce と違えば受け取らない", async () => {
      await expect(callbackWithIdTokenNonce("other-nonce")).rejects.toThrow(/nonce/);
    });
  });
});
