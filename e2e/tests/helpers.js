import { expect } from "@playwright/test";
import { DEMO_USER_PASSWORD } from "../playwright.config.js";

export const ISSUER = "http://localhost:8080";
export const ACR_PASSWORD = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password";
export const ACR_PASSKEY = "urn:oasis:names:tc:SAML:2.0:ac:classes:PublicKey";

/**
 * 認可サーバのログイン画面でパスワードを入れ、同意の画面で全部の scope に同意する。
 * 認可サーバは起動ごとに空（H2 のメモリ）で、各テストはそのクライアントの初めてのログインなので、同意の画面は必ず出る
 * （どちらのクライアントも同意を求める登録。出なければ落とす）。
 */
export async function signInAtAuthServer(page) {
  await expect(page).toHaveURL(`${ISSUER}/login`);
  await page.fill("#username", "user");
  await page.fill("#password", DEMO_USER_PASSWORD);
  await page.click("button[type=submit]");
  await consent(page);
}

/** 同意の画面で全部の scope に同意する（出なければ落とす）。 */
export async function consent(page) {
  const submit = page.locator("#submit-consent");
  await expect(submit).toBeVisible();
  for (const box of await page.locator("input[name=scope]").all()) {
    await box.check();
  }
  await submit.click();
}

/**
 * Chromium の仮想の認証器を付ける（WebAuthn の CDP。この page だけに効く）。
 * 端末の中の認証器（internal）・発見可能な資格情報・UV あり・利用者の操作は自動で済ませる。
 */
export async function addVirtualAuthenticator(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return {
    credentials: async () => (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials,
  };
}

/** 捕まえていない例外と console.error を集める（最後に空であることを見る）。 */
export function collectBrowserErrors(page) {
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => m.type() === "error" && errors.push(`console: ${m.text()}`));
  return errors;
}

/** 画面にトークンの値そのもの（JWT は eyJ で始まる）が出ていないこと。 */
export async function expectNoTokenOnPage(page) {
  await expect(page.locator("body")).not.toContainText("eyJ");
}

/** 表（<th>名前</th><td>値</td>）から値を読む。 */
export function cell(page, tableId, key) {
  return page.locator(`#${tableId} tr`).filter({ has: page.locator("th", { hasText: new RegExp(`^${key}$`) }) }).locator("td");
}
