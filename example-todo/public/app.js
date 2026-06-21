// app.js — the todo UI. All todo text is sealed/opened client-side via the
// CryptoSession. The server only ever sees ciphertext payloads.

import { register, login, logout, me, CryptoSession } from "./cryptosql.js";

let session = null; // CryptoSession
let todos = []; // [{ id, position, done, created_at, payload, _text }]

const $ = (id) => document.getElementById(id);
const authView = $("auth");
const appView = $("app");
const statusEl = $("status");

function setStatus(msg, kind = "") {
  statusEl.textContent = msg || "";
  statusEl.className = kind;
}

// ---- todo API (payload is opaque to the server) ---------------------------
const todoApi = {
  list: () => fetch("/api/todos", { credentials: "same-origin" }).then((r) => r.json()),
  create: (body) =>
    fetch("/api/todos", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(body),
    }).then((r) => r.json()),
  update: (id, body) =>
    fetch("/api/todos/" + id, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(body),
    }).then((r) => r.json()),
  remove: (id) =>
    fetch("/api/todos/" + id, { method: "DELETE", credentials: "same-origin" }).then((r) =>
      r.json()
    ),
};

// ---- load + decrypt -------------------------------------------------------
async function loadTodos() {
  const { todos: rows } = await todoApi.list();
  todos = [];
  for (const row of rows) {
    let text = "(unable to decrypt)";
    try {
      const obj = await session.open(row.id, row.payload);
      text = obj.text;
    } catch (e) {
      console.warn("decrypt failed for", row.id, e);
    }
    todos.push({ ...row, _text: text });
  }
  render();
}

// ---- create / mutate (encrypt before sending) -----------------------------
async function addTodo(text) {
  // Generate the id client-side: the per-record encryption key is derived from
  // it (DEK = HKDF(PMK, id)), so the client must own the id. The server stores
  // it as an opaque uuid and never derives anything from it.
  const id = crypto.randomUUID();
  const payload = await session.seal(id, { text });
  await todoApi.create({ id, payload, position: Date.now(), done: false });
  await loadTodos();
}

async function toggleTodo(t) {
  const payload = await session.seal(t.id, { text: t._text });
  await todoApi.update(t.id, { payload, position: t.position, done: !t.done });
  await loadTodos();
}

async function deleteTodo(t) {
  await todoApi.remove(t.id);
  await loadTodos();
}

// ---- render ---------------------------------------------------------------
function render() {
  const list = $("todoList");
  list.innerHTML = "";
  if (todos.length === 0) {
    list.innerHTML = '<li class="empty">No todos yet. Add one above.</li>';
    return;
  }
  for (const t of todos) {
    const li = document.createElement("li");
    li.className = t.done ? "done" : "";

    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = !!t.done;
    box.onchange = () => toggleTodo(t);

    const span = document.createElement("span");
    span.className = "text";
    span.textContent = t._text;

    const cipher = document.createElement("code");
    cipher.className = "cipher";
    cipher.title = "What the server actually stores (ciphertext)";
    cipher.textContent = t.payload.slice(0, 28) + "…";

    const del = document.createElement("button");
    del.className = "del";
    del.textContent = "×";
    del.onclick = () => deleteTodo(t);

    li.append(box, span, cipher, del);
    list.append(li);
  }
}

// ---- auth flows -----------------------------------------------------------
async function doRegister() {
  const username = $("username").value.trim();
  if (!username) return setStatus("Enter a username", "err");
  try {
    setStatus("Creating passkey…");
    const { prfEnabled } = await register(username);
    if (!prfEnabled) {
      setStatus(
        "Passkey created, but this authenticator doesn't support PRF. " +
          "Encryption keys can't be derived from it (demo requires PRF).",
        "warn"
      );
    } else {
      setStatus("Passkey created. Now log in.", "ok");
    }
  } catch (e) {
    setStatus("Registration failed: " + e.message, "err");
  }
}

async function doLogin() {
  const username = $("username").value.trim();
  if (!username) return setStatus("Enter a username", "err");
  try {
    setStatus("Authenticating…");
    const result = await login(username);
    session = result.session;
    if (!result.prfAvailable) {
      setStatus(
        "Logged in, but PRF unavailable on this authenticator — cannot derive " +
          "encryption keys. Use a platform passkey (Touch ID / Windows Hello) that supports PRF.",
        "err"
      );
      return;
    }
    enterApp(username);
  } catch (e) {
    setStatus("Login failed: " + e.message, "err");
  }
}

async function doLogout() {
  if (session) session.lock();
  session = null;
  todos = [];
  await logout();
  appView.hidden = true;
  authView.hidden = false;
  setStatus("Logged out.", "");
}

function enterApp(username) {
  authView.hidden = true;
  appView.hidden = false;
  $("who").textContent = username;
  setStatus("");
  loadTodos();
}

// ---- wire up --------------------------------------------------------------
$("registerBtn").onclick = doRegister;
$("loginBtn").onclick = doLogin;
$("logoutBtn").onclick = doLogout;
$("addForm").onsubmit = async (e) => {
  e.preventDefault();
  const input = $("newTodo");
  const text = input.value.trim();
  if (!text) return;
  input.value = "";
  try {
    await addTodo(text);
  } catch (err) {
    setStatus("Add failed: " + err.message, "err");
  }
};

// On load, we do NOT auto-resume the app even if a session cookie exists,
// because the encryption keys live only in memory and require a fresh passkey
// assertion to re-derive. A valid cookie alone can't decrypt anything.
me().then((u) => {
  if (u) setStatus(`Session for "${u.username}" exists — log in again to derive keys.`, "");
});
