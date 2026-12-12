import { DEFAULT_ISSUER, settings } from "./config.js";
import { createUserManager, fetchUserInfo, handleCallback, login } from "./auth.js";
import { render, showError, toViewModel } from "./view.js";

const issuer = import.meta.env.VITE_AUTH_ISSUER ?? DEFAULT_ISSUER;
const userManager = createUserManager(settings({ authority: issuer, origin: window.location.origin }));

document.getElementById("login").addEventListener("click", () => login(userManager));
document.getElementById("logout").addEventListener("click", () => userManager.signoutRedirect());

async function start() {
  let user = null;
  if (window.location.pathname === "/callback") {
    try {
      user = await handleCallback(userManager, window.location.href, { issuer });
    } finally {
      // コードと state をアドレスバーと履歴に残さない
      window.history.replaceState({}, "", "/");
    }
  } else {
    user = await userManager.getUser(); // メモリだけなので、再読み込みの後は null
  }
  if (!user || user.expired) {
    render(document, null);
    return;
  }
  render(document, toViewModel(user, await fetchUserInfo(userManager, user)));
}

start().catch((e) => {
  render(document, null);
  showError(document, e.message);
});
