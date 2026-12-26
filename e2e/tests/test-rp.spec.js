import { expect, test } from "@playwright/test";
import { ACR_PASSWORD, ISSUER, cell, expectNoTokenOnPage, signInAtAuthServer } from "./helpers.js";

const RP = "http://127.0.0.1:9000";

// サーバー側でトークンを持つテスト用 RP（test-rp/・機密クライアント oidc-client）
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
