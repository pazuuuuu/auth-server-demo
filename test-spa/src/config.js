import { InMemoryWebStorage, WebStorageStateStore } from "oidc-client-ts";

export const CLIENT_ID = "spa-client";

/** 認可サーバの issuer。変えるときは VITE_AUTH_ISSUER（test-rp の AUTH_ISSUER と同じ意味）。 */
export const DEFAULT_ISSUER = "http://localhost:8080";

/**
 * oidc-client-ts の設定。
 * - トークン（userStore）はメモリだけ（2026-12-12 利用者判断）。ライブラリの既定は sessionStorage なので必ず差し替える
 * - ログインの往復の間だけ要る値（state・nonce・PKCE の code_verifier。stateStore）は、ページの遷移をまたぐのでメモリには置けない。
 *   既定の localStorage でなく sessionStorage（このタブだけ）に置き、ライブラリが戻ってきたときに消す
 * - リフレッシュトークンは出ないので、裏での更新（silent renew）はしない。期限が切れたらログインし直す
 */
export function settings({ authority, origin, metadata }) {
  return {
    authority,
    client_id: CLIENT_ID,
    redirect_uri: `${origin}/callback`,
    post_logout_redirect_uri: `${origin}/`,
    response_type: "code",
    scope: "openid profile",
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
    automaticSilentRenew: false,
    monitorSession: false,
    loadUserInfo: false, // userinfo は自分で取りに行き、ID トークンと分けて見せる（main.js）
    ...(metadata ? { metadata } : {}),
  };
}
