import { describe, expect, it } from "vitest";
import { render, toViewModel } from "../src/view.js";
import { fakeJwt } from "./helpers.js";

function page() {
  document.body.innerHTML = `
    <section id="anonymous"></section>
    <section id="signed-in"><table id="id-token"></table><table id="userinfo"></table><table id="access-token"></table></section>`;
  return document;
}

const ID_TOKEN = fakeJwt({ sub: "user", acr: "Password", name: '<img src=x onerror="window.pwned=1">' });
const user = {
  id_token: ID_TOKEN,
  access_token: "access-token-value-must-not-be-shown",
  scopes: ["profile", "openid"],
  expires_at: 1_800_000_000,
};

describe("画面", () => {
  it("claim と scope を見せ、トークンの値そのものは出さない", () => {
    const doc = page();
    render(doc, toViewModel(user, { sub: "user", name: "テスト" }));

    const text = doc.body.textContent;
    expect(text).toContain("Password");
    expect(text).toContain("openid profile");
    expect(text).toContain("なし"); // リフレッシュトークン
    expect(doc.body.innerHTML).not.toContain("access-token-value-must-not-be-shown");
    expect(doc.body.innerHTML).not.toContain(ID_TOKEN);
    expect(doc.getElementById("anonymous").hidden).toBe(true);
  });

  it("claim に HTML が入っていても要素にしない", () => {
    const doc = page();
    render(doc, toViewModel(user, {}));

    expect(doc.querySelector("img")).toBeNull();
    expect(doc.body.textContent).toContain("<img src=x");
  });

  it("ログインしていなければ入口だけを見せる", () => {
    const doc = page();
    render(doc, null);

    expect(doc.getElementById("anonymous").hidden).toBe(false);
    expect(doc.getElementById("signed-in").hidden).toBe(true);
  });
});
