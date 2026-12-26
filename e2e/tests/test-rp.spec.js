import { expect, test } from "@playwright/test";
import { DEMO_USER_PASSWORD } from "../playwright.config.js";
import {
  ACR_PASSKEY,
  ACR_PASSWORD,
  ISSUER,
  addVirtualAuthenticator,
  cell,
  collectBrowserErrors,
  expectNoTokenOnPage,
  signInAtAuthServer,
} from "./helpers.js";

const RP = "http://127.0.0.1:9000";

// サーバー側でトークンを持つテスト用 RP（test-rp/・機密クライアント oidc-client）。
// 2つ目のテストは、1つ目で oidc-client に同意した後の認可サーバで動く（同じ起動・同じ利用者）。順に流す
test.describe.configure({ mode: "serial" });

test("サーバー側の RP：パスワードでログインして claim が出て、ログアウトすると認可サーバからも抜ける", async ({ page }) => {
  await test.step("ログイン", async () => {
    await page.goto(`${RP}/`);
    await page.click("#login");
    await signInAtAuthServer(page);
    await expect(page).toHaveURL(`${RP}/me`);
  });

  await test.step("claim とトークンの有無が出て、値そのものは出ない", async () => {
    await expect(cell(page, "id-token", "iss")).toHaveText(ISSUER);
    await expect(cell(page, "id-token", "acr")).toHaveText(ACR_PASSWORD);
    await expect(cell(page, "access-token", "リフレッシュトークン")).toHaveText("あり");
    await expectNoTokenOnPage(page);
  });

  await test.step("ログアウトすると、次のログインでパスワードを聞かれる", async () => {
    const logout = page.waitForRequest((r) => r.url().startsWith(`${ISSUER}/connect/logout`));
    await page.click("#logout");
    const params = new URL((await logout).url()).searchParams;
    expect(params.get("id_token_hint")).toBeTruthy();
    expect(params.get("post_logout_redirect_uri")).toBe(`${RP}/`);
    await expect(page).toHaveURL(`${RP}/`);

    await page.click("#login");
    await expect(page).toHaveURL(`${ISSUER}/login`);
    await expect(page.locator("#password")).toBeVisible();
  });
});

test("サーバー側の RP：パスキーを登録し、RP からパスキーでログインすると RP に戻り、acr と amr がパスキーになる", async ({ page }) => {
  const errors = collectBrowserErrors(page);
  const authenticator = await addVirtualAuthenticator(page);

  await test.step("パスワードでログインして、認可サーバの画面でパスキーを登録する", async () => {
    await page.goto(`${ISSUER}/login`);
    await page.fill("#username", "user");
    await page.fill("#password", DEMO_USER_PASSWORD);
    await page.click("button[type=submit]");
    await expect(page).toHaveURL(`${ISSUER}/`);
    // パスワードのログインの直後なので、入れ直し（docs/harness.md §7.13）を求められずに登録できる
    await page.click("text=Register Passkey");
    await expect(page.locator("#message")).toHaveText("Passkey registered successfully!");
    const credentials = await authenticator.credentials();
    expect(credentials).toHaveLength(1);
    expect(credentials[0].rpId).toBe("localhost");  // RP ID は issuer のホスト（docs/harness.md §7.10）
    expect(credentials[0].isResidentCredential).toBe(true);
  });

  await test.step("認可サーバのセッションを捨てる（認証器の資格情報は残る）", async () => {
    await page.context().clearCookies();
  });

  await test.step("RP からログインに来て、パスキーでログインすると RP に戻る", async () => {
    await page.goto(`${RP}/`);
    await page.click("#login");
    await expect(page).toHaveURL(`${ISSUER}/login`);
    await page.click("text=Sign in with Passkey");
    // 同意は1つ目のテストで済んでいる（同じクライアント・同じ利用者）ので、同意の画面を通らずに戻る
    await expect(page).toHaveURL(`${RP}/me`);
  });

  await test.step("acr と amr がパスキーを表す", async () => {
    await expect(cell(page, "id-token", "acr")).toHaveText(ACR_PASSKEY);
    await expect(cell(page, "id-token", "amr")).toHaveText("[pop, user]");
    await expectNoTokenOnPage(page);
  });

  expect(errors).toEqual([]);
});

test("パスキーのログインで、サーバの応答の戻り先がこのサーバの外を指していたら使わずトップへ進む", async ({ page }) => {
  // 2つ目のテストの認証器とは別の page なので、ここで登録し直す
  await addVirtualAuthenticator(page);
  await page.goto(`${ISSUER}/login`);
  await page.fill("#username", "user");
  await page.fill("#password", DEMO_USER_PASSWORD);
  await page.click("button[type=submit]");
  await page.click("text=Register Passkey");
  await expect(page.locator("#message")).toHaveText("Passkey registered successfully!");
  await page.context().clearCookies();

  // 応答の戻り先だけを外のものに差し替える（ログインそのものは本物）
  await page.route(`${ISSUER}/login/webauthn`, async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    expect(body.authenticated).toBe(true);
    await route.fulfill({ response, json: { ...body, redirectUrl: "https://attacker.example/steal" } });
  });
  // 守りが壊れても外へは出ない（名前を引く前に止める）
  await page.route("https://attacker.example/**", (route) => route.abort());
  await page.goto(`${ISSUER}/login`);
  await page.click("text=Sign in with Passkey");
  await expect(page).toHaveURL(`${ISSUER}/`);
});

test("パスキーのログインの戻り先の守り：このサーバの外・読めない値はトップ、このサーバのパスはそのまま", async ({ page }) => {
  await page.goto(`${ISSUER}/login`);
  const cases = [
    ["https://attacker.example/steal", "/"],
    ["//attacker.example/steal", "/"],
    ["/\\attacker.example/steal", "/"],
    ["javascript:alert(1)", "/"],
    ["data:text/html,hi", "/"],
    [" https://attacker.example", "/"],
    ["\t//attacker.example", "/"],
    ["http://localhost:9999/", "/"],
    [undefined, "/"],
    [null, "/"],
    [42, "/"],
    ["/oauth2/authorize?client_id=x&continue", `${ISSUER}/oauth2/authorize?client_id=x&continue`],
    [`${ISSUER}/oauth2/authorize?x=1`, `${ISSUER}/oauth2/authorize?x=1`],
  ];
  const results = await page.evaluate((inputs) => inputs.map((url) => window.sameOriginOrHome(url)), cases.map(([url]) => url));
  expect(results).toEqual(cases.map(([, expected]) => expected));
});
