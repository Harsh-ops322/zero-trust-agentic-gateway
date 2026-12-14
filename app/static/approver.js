const STORE = sessionStorage;
const POLL_MS = 10000;
const el = (id) => document.getElementById(id);

let config;

function randomString(bytes) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return base64url(data);
}

function base64url(data) {
  return btoa(String.fromCharCode(...data)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function challengeFor(verifier) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}

function redirectUri() {
  return `${location.origin}/approver`;
}

async function startLogin() {
  const verifier = randomString(48);
  const state = randomString(16);
  STORE.setItem("pkce_verifier", verifier);
  STORE.setItem("pkce_state", state);
  const params = new URLSearchParams({
    response_type: "code",
    client_id: config.client_id,
    redirect_uri: redirectUri(),
    scope: "openid",
    state,
    code_challenge: await challengeFor(verifier),
    code_challenge_method: "S256",
  });
  location.assign(`${config.issuer}/protocol/openid-connect/auth?${params}`);
}

async function tokenRequest(fields) {
  const response = await fetch(`${config.issuer}/protocol/openid-connect/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: config.client_id, ...fields }),
  });
  if (!response.ok) throw new Error("login failed");
  const tokens = await response.json();
  STORE.setItem("access_token", tokens.access_token);
  STORE.setItem("refresh_token", tokens.refresh_token);
}

async function finishLogin(params) {
  const expected = STORE.getItem("pkce_state");
  const verifier = STORE.getItem("pkce_verifier");
  STORE.removeItem("pkce_state");
  STORE.removeItem("pkce_verifier");
  history.replaceState(null, "", redirectUri());
  if (!expected || params.get("state") !== expected) throw new Error("login state mismatch");
  await tokenRequest({
    grant_type: "authorization_code",
    code: params.get("code"),
    redirect_uri: redirectUri(),
    code_verifier: verifier,
  });
}

async function refresh() {
  const token = STORE.getItem("refresh_token");
  if (!token) return false;
  try {
    await tokenRequest({ grant_type: "refresh_token", refresh_token: token });
    return true;
  } catch {
    STORE.clear();
    return false;
  }
}

async function api(path, options = {}, retried = false) {
  const response = await fetch(path, {
    ...options,
    headers: { ...options.headers, Authorization: `Bearer ${STORE.getItem("access_token")}` },
  });
  if (response.status === 401 && !retried && (await refresh())) return api(path, options, true);
  return response;
}

function say(text, isError = false) {
  const status = el("status");
  status.textContent = text;
  status.className = isError ? "error" : "";
}

function tag(name, text, className) {
  const node = document.createElement(name);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function renderCard(item) {
  const card = tag("section", undefined, "card");
  card.append(tag("h2", `Session ${item.session_id}`));
  card.append(tag("p", `Requested by ${item.owner} at ${new Date(item.created_at * 1000).toLocaleString()}`, "meta"));
  const decisions = {};
  const submit = tag("button", "Submit decisions", "submit");
  submit.disabled = true;
  const refreshSubmit = () => {
    submit.disabled = item.actions.actions.some((action) => !decisions[action.id]);
  };
  for (const action of item.actions.actions) {
    const box = tag("div", undefined, "action");
    box.append(tag("h3", action.name));
    box.append(tag("p", action.reason, "reason"));
    box.append(tag("pre", JSON.stringify(action.args, null, 2)));
    const buttons = [["approve", "Approve"], ["reject", "Reject"]].map(([value, label]) => {
      const button = tag("button", label, value);
      button.addEventListener("click", () => {
        decisions[action.id] = value;
        buttons.forEach((other) => other.classList.toggle("chosen", other === button));
        refreshSubmit();
      });
      return button;
    });
    box.append(...buttons);
    card.append(box);
  }
  submit.addEventListener("click", async () => {
    submit.disabled = true;
    const response = await api(`/v1/sessions/${encodeURIComponent(item.session_id)}/approvals`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decisions }),
    });
    say(response.ok ? "Decision recorded." : `Could not submit (${response.status}).`, !response.ok);
    await loadQueue();
  });
  card.append(submit);
  return card;
}

async function loadQueue() {
  const response = await api("/v1/approvals/pending");
  if (response.status === 401) return showSignedOut();
  if (!response.ok) return say(`Could not load approvals (${response.status}). Approver role required.`, true);
  const items = await response.json();
  el("queue").replaceChildren(...items.map(renderCard));
  say(items.length ? `${items.length} waiting.` : "Nothing waiting.");
}

function showSignedOut() {
  el("login").hidden = false;
  el("logout").hidden = true;
  el("queue").replaceChildren();
  say("Sign in as an approver to see pending requests.");
}

async function main() {
  config = await (await fetch("/approver/config.json")).json();
  el("login").addEventListener("click", startLogin);
  el("logout").addEventListener("click", () => {
    STORE.clear();
    showSignedOut();
  });
  const params = new URLSearchParams(location.search);
  if (params.has("code")) {
    try {
      await finishLogin(params);
    } catch (error) {
      return say(error.message, true);
    }
  }
  if (!STORE.getItem("access_token")) return showSignedOut();
  el("logout").hidden = false;
  await loadQueue();
  setInterval(loadQueue, POLL_MS);
}

main();
