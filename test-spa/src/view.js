import { decodeJwtPayload } from "./checks.js";

/**
 * 画面に出すものだけを取り出す。トークンの値そのものは入れない（test-rp と同じ。docs/test-rp.md §3）。
 */
export function toViewModel(user, userinfo) {
  return {
    idTokenClaims: sortedEntries(decodeJwtPayload(user.id_token)),
    userinfo: sortedEntries(userinfo ?? {}),
    accessToken: [
      ["scope", (user.scopes ?? []).slice().sort().join(" ")],
      ["期限", user.expires_at ? new Date(user.expires_at * 1000).toISOString() : "不明"],
      ["リフレッシュトークン", user.refresh_token ? "あり" : "なし"],
    ],
  };
}

/** 表を作る。値は textContent で入れる（claim に HTML が入っていても、要素にならない）。 */
export function renderTable(table, entries) {
  table.replaceChildren();
  for (const [key, value] of entries) {
    const row = table.ownerDocument.createElement("tr");
    const th = table.ownerDocument.createElement("th");
    const td = table.ownerDocument.createElement("td");
    th.textContent = key;
    td.textContent = typeof value === "string" ? value : JSON.stringify(value);
    row.append(th, td);
    table.append(row);
  }
}

export function render(doc, model) {
  doc.getElementById("anonymous").hidden = model !== null;
  doc.getElementById("signed-in").hidden = model === null;
  if (model) {
    renderTable(doc.getElementById("id-token"), model.idTokenClaims);
    renderTable(doc.getElementById("userinfo"), model.userinfo);
    renderTable(doc.getElementById("access-token"), model.accessToken);
  }
}

export function showError(doc, message) {
  const el = doc.getElementById("error");
  el.textContent = message;
  el.hidden = false;
}

function sortedEntries(object) {
  return Object.entries(object).sort(([a], [b]) => a.localeCompare(b));
}
