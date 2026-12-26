import { expect, test } from "@playwright/test";
import { ACR_PASSWORD, ISSUER, cell, collectBrowserErrors, expectNoTokenOnPage, signInAtAuthServer } from "./helpers.js";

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
