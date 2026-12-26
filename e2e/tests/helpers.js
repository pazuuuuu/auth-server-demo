import { expect } from "@playwright/test";
import { DEMO_USER_PASSWORD } from "../playwright.config.js";

export const ISSUER = "http://localhost:8080";
export const ACR_PASSWORD = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password";

/** 認可サーバのログイン画面でパスワードを入れる。同意を求められたら、全部の scope に同意する。 */
export async function signInAtAuthServer(page) {
  await expect(page).toHaveURL(`${ISSUER}/login`);
  await page.fill("#username", "user");
  await page.fill("#password", DEMO_USER_PASSWORD);
  await page.click("button[type=submit]");
  await consentIfAsked(page);
}

/** 同意はクライアントごとに一度だけ（認可サーバに残る）。初めてのときだけ同意の画面が出る。 */
export async function consentIfAsked(page) {
  const consent = page.locator("#submit-consent");
  await page.waitForLoadState();
  if (await consent.isVisible()) {
    for (const box of await page.locator("input[name=scope]").all()) {
      await box.check();
    }
    await consent.click();
  }
}

/** 画面にトークンの値そのもの（JWT は eyJ で始まる）が出ていないこと。 */
export async function expectNoTokenOnPage(page) {
  await expect(page.locator("body")).not.toContainText("eyJ");
}

/** 表（<th>名前</th><td>値</td>）から値を読む。 */
export function cell(page, tableId, key) {
  return page.locator(`#${tableId} tr`).filter({ has: page.locator("th", { hasText: new RegExp(`^${key}$`) }) }).locator("td");
}
