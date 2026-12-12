import { UserManager } from "oidc-client-ts";
import { CLIENT_ID } from "./config.js";
import { authorizationResponseIssuerProblem, decodeJwtPayload, idTokenProblems } from "./checks.js";

export function createUserManager(oidcSettings) {
  return new UserManager(oidcSettings);
}

/** 認可サーバへ移る。PKCE（S256）と state はライブラリが付ける。nonce はライブラリが作らないのでここで作る。 */
export function login(userManager) {
  return userManager.signinRedirect({ nonce: crypto.randomUUID() });
}

/**
 * 認可サーバから戻ってきたときの処理。ライブラリに渡す前に認可の応答の iss を、受け取った後に ID トークンを確かめる。
 * どちらかが違えば、受け取ったトークンを捨てて例外にする。
 */
export async function handleCallback(userManager, url, { issuer, nowSeconds = Math.floor(Date.now() / 1000) }) {
  const issProblem = authorizationResponseIssuerProblem(url, issuer);
  if (issProblem) {
    throw new Error(issProblem);
  }
  const user = await userManager.signinRedirectCallback(url);
  let problems;
  try {
    problems = idTokenProblems(decodeJwtPayload(user.id_token), { issuer, clientId: CLIENT_ID, nowSeconds });
  } catch (e) {
    problems = [`ID トークンを読めない（${e.message}）`];
  }
  if (problems.length > 0) {
    await userManager.removeUser();
    throw new Error(`ID トークンを受け取らなかった：${problems.join("・")}`);
  }
  return user;
}

/** userinfo を取る（Authorization ヘッダーで送る。Cookie は送らない）。 */
export async function fetchUserInfo(userManager, user) {
  const endpoint = await userManager.metadataService.getUserInfoEndpoint();
  const response = await fetch(endpoint, {
    headers: { Authorization: `Bearer ${user.access_token}` },
    credentials: "omit",
  });
  if (!response.ok) {
    throw new Error(`userinfo が ${response.status} を返した`);
  }
  return response.json();
}
