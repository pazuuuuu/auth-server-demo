import { beforeEach, describe, expect, it } from "vitest";
import { OidcClient, User } from "oidc-client-ts";
import { settings } from "../src/config.js";
import { createUserManager } from "../src/auth.js";
import { ISSUER, METADATA, ORIGIN, fakeJwt } from "./helpers.js";

const oidcSettings = () => settings({ authority: ISSUER, origin: ORIGIN, metadata: METADATA });

beforeEach(() => {
  window.sessionStorage.clear();
  window.localStorage.clear();
});

describe("トークンの置き場所（メモリだけ）", () => {
  it("受け取ったトークンを sessionStorage にも localStorage にも置かない", async () => {
    const userManager = createUserManager(oidcSettings());
    await userManager.storeUser(new User({
      access_token: "access-token-value",
      id_token: fakeJwt({ sub: "user" }),
      token_type: "Bearer",
      profile: { sub: "user" },
    }));

    // メモリには入っている（空振りでないこと）
    expect((await userManager.getUser()).access_token).toBe("access-token-value");
    expect(window.sessionStorage.length).toBe(0);
    expect(window.localStorage.length).toBe(0);
  });

  it("作り直す（＝再読み込み）とトークンは残らない", async () => {
    await createUserManager(oidcSettings()).storeUser(new User({
      access_token: "access-token-value", token_type: "Bearer", profile: { sub: "user" },
    }));

    expect(await createUserManager(oidcSettings()).getUser()).toBeNull();
  });
});

describe("認可要求", () => {
  it("公開クライアントとして PKCE の S256・state・nonce を付け、往復の値はこのタブの sessionStorage にだけ置く", async () => {
    const request = await new OidcClient(oidcSettings()).createSigninRequest({ nonce: "n-123" });
    const url = new URL(request.url);

    expect(url.origin + url.pathname).toBe(`${ISSUER}/oauth2/authorize`);
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("client_id")).toBe("spa-client");
    expect(url.searchParams.get("redirect_uri")).toBe(`${ORIGIN}/callback`);
    expect(url.searchParams.get("scope")).toBe("openid profile");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.get("state")).toBeTruthy();
    expect(url.searchParams.get("nonce")).toBe("n-123");
    // 秘密は持たない
    expect(url.searchParams.has("client_secret")).toBe(false);

    expect(window.sessionStorage.length).toBe(1);
    expect(window.localStorage.length).toBe(0);
  });

  it("ログアウトの戻り先はこの SPA の根元", () => {
    expect(oidcSettings().post_logout_redirect_uri).toBe(`${ORIGIN}/`);
  });
});
