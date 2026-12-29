import { expect, test } from "@playwright/test";
import { ACR_PASSWORD, ISSUER, cell, collectBrowserErrors, consent, expectNoTokenOnPage, signInAtAuthServer } from "./helpers.js";

const SPA = "http://127.0.0.1:9100";

/** ブラウザの保存領域（sessionStorage・localStorage）の中身を文字列で読む。 */
const storage = (page) => page.evaluate(() => JSON.stringify({ ...window.sessionStorage, ...window.localStorage }));

// ブラウザだけで動くテスト用 RP（test-spa/・公開クライアント spa-client。トークンはメモリだけ）
test("SPA：ログインして claim が出て、トークンはブラウザに保存されず、ログアウトすると認可サーバからも抜ける", async ({ page }) => {
  const errors = collectBrowserErrors(page);

  await test.step("ログイン", async () => {
    await page.goto(`${SPA}/`);
    await page.click("#login");
    await signInAtAuthServer(page);
    await expect(page).toHaveURL(`${SPA}/`);  // コードと state はアドレスバーに残さない
    await expect(page.locator("#signed-in")).toBeVisible();
    await expect(page.locator("#error")).toBeHidden();
  });

  await test.step("claim が出て、リフレッシュトークンは無く、値そのものは出ない", async () => {
    await expect(cell(page, "id-token", "iss")).toHaveText(ISSUER);
    await expect(cell(page, "id-token", "aud")).toHaveText("spa-client");
    await expect(cell(page, "id-token", "azp")).toHaveText("spa-client");
    await expect(cell(page, "id-token", "acr")).toHaveText(ACR_PASSWORD);
    await expect(cell(page, "access-token", "scope")).toHaveText("openid profile");
    await expect(cell(page, "access-token", "リフレッシュトークン")).toHaveText("なし");
    await expectNoTokenOnPage(page);
  });

  await test.step("トークンはブラウザの保存領域に無い（メモリだけ）", async () => {
    const saved = await storage(page);
    expect(saved).not.toContain("eyJ");
    expect(saved).not.toContain("access_token");
  });

  await test.step("再読み込みすると入口に戻り、もう一度ログインするとパスワードを聞かれずに戻る", async () => {
    await page.reload();
    await expect(page.locator("#anonymous")).toBeVisible();
    await page.click("#login");
    await expect(page.locator("#signed-in")).toBeVisible();
    await expect(page.locator("#error")).toBeHidden();
    await expect(page).toHaveURL(`${SPA}/`);
  });

  await test.step("ログアウトすると、次のログインでパスワードを聞かれる", async () => {
    const logout = page.waitForRequest((r) => r.url().startsWith(`${ISSUER}/connect/logout`));
    await page.click("#logout");
    const params = new URL((await logout).url()).searchParams;
    expect(params.get("id_token_hint")).toBeTruthy();
    expect(params.get("post_logout_redirect_uri")).toBe(`${SPA}/`);
    await expect(page.locator("#anonymous")).toBeVisible();

    await page.click("#login");
    await expect(page).toHaveURL(`${ISSUER}/login`);
    await expect(page.locator("#password")).toBeVisible();
  });

  await page.goto(`${SPA}/`);
  await expect(page.locator("#error")).toBeHidden();
  expect(errors).toEqual([]);
});

// 誰でも登録できる画面（docs/deploy.md §10）。スマホで試す流れ：SPA から来て登録し、そのままログインして SPA に戻る
test("SPA：ログインの画面から登録し、その利用者でログインすると SPA に戻る", async ({ page }) => {
  const errors = collectBrowserErrors(page);
  const username = `e2e-${Date.now().toString(36)}`;
  const password = "e2e-only-signup-pass-0123";

  await test.step("SPA から登録の画面へ", async () => {
    await page.goto(`${SPA}/`);
    await page.click("#login");
    await expect(page).toHaveURL(`${ISSUER}/login`);
    await page.click("text=Create an account");
    await expect(page).toHaveURL(`${ISSUER}/signup`);
  });

  await test.step("形の違う利用者名は、ブラウザが送る前に止める（pattern が本物のブラウザで効く）", async () => {
    let posts = 0;
    const count = (r) => r.method() === "POST" && r.url() === `${ISSUER}/signup` && posts++;
    page.on("request", count);
    await page.fill("#username", "Bad Name");
    await page.fill("#password", password);
    await page.fill("#confirmPassword", password);
    await page.click("button[type=submit]");
    await expect(page).toHaveURL(`${ISSUER}/signup`);
    expect(await page.locator("#username").evaluate((el) => el.validity.patternMismatch)).toBe(true);
    expect(posts).toBe(0);  // サーバへは送っていない
    page.off("request", count);
  });

  await test.step("登録するとログインの画面に戻り、知らせが出る", async () => {
    await page.fill("#username", username);
    expect(await page.locator("#username").evaluate((el) => el.validity.valid)).toBe(true);
    await page.click("button[type=submit]");
    await expect(page).toHaveURL(`${ISSUER}/login?signedup`);
    await expect(page.locator(".alert-success")).toContainText("Account created.");
  });

  await test.step("その利用者でログインすると、同意の後で SPA に戻る", async () => {
    await page.fill("#username", username);
    await page.fill("#password", password);
    await page.click("button[type=submit]");
    await consent(page);
    await expect(page).toHaveURL(`${SPA}/`);
    await expect(page.locator("#signed-in")).toBeVisible();
    await expect(cell(page, "id-token", "acr")).toHaveText(ACR_PASSWORD);
    // sub は利用者名でなく内部 ID（UUID。docs/harness.md §7.14）。行が無ければ toHaveText が落ちる
    await expect(cell(page, "id-token", "sub")).toHaveText(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  });

  expect(errors).toEqual([]);
});
