// CryptoSQL example server.
//
// This server does TWO things and deliberately nothing else interesting:
//   1. Authenticates users with WebAuthn passkeys (registration + login).
//   2. Stores and serves todo rows whose `payload` column is OPAQUE CIPHERTEXT.
//
// The server NEVER sees todo text, NEVER holds an encryption key, and NEVER
// decrypts anything. The `payload` is a base64 CSQL blob produced in the
// browser. From this server's point of view it's just bytes keyed by owner.
//
// Note: PRF-derived data keys are computed entirely client-side. The server's
// only role in the crypto is verifying the passkey signature for *auth*.

import express from "express";
import session from "express-session";
import Database from "better-sqlite3";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { randomUUID, randomBytes } from "node:crypto";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";

const __dirname = dirname(fileURLToPath(import.meta.url));

// ---- Relying Party config -------------------------------------------------
// For local dev these defaults work at http://localhost:3000.
const RP_NAME = "CryptoSQL Todo";
const RP_ID = process.env.RP_ID || "localhost";
const ORIGIN = process.env.ORIGIN || "http://localhost:3000";
const PORT = process.env.PORT || 3000;

// ---- Database -------------------------------------------------------------
const db = new Database(join(__dirname, "todos.db"));
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id          TEXT PRIMARY KEY,
    username    TEXT UNIQUE NOT NULL,
    created_at  INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS credentials (
    id            TEXT PRIMARY KEY,        -- base64url credential ID
    user_id       TEXT NOT NULL REFERENCES users(id),
    public_key    BLOB NOT NULL,           -- COSE public key bytes
    counter       INTEGER NOT NULL,
    transports    TEXT,
    prf_enabled   INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS todos (
    id          TEXT PRIMARY KEY,          -- public uuid
    owner_id    TEXT NOT NULL REFERENCES users(id),
    position    INTEGER NOT NULL,          -- public sort key
    done        INTEGER NOT NULL DEFAULT 0,-- public flag (accepted metadata leak)
    created_at  INTEGER NOT NULL,          -- public
    payload     TEXT NOT NULL              -- PRIVATE: base64 CSQL blob, opaque to server
  );
  CREATE INDEX IF NOT EXISTS idx_todos_owner ON todos(owner_id, position);
`);

// ---- App ------------------------------------------------------------------
const app = express();
app.use(express.json({ limit: "256kb" }));
app.use(
  session({
    secret: process.env.SESSION_SECRET || randomBytes(32).toString("hex"),
    resave: false,
    saveUninitialized: true,
    cookie: { httpOnly: true, sameSite: "lax", secure: ORIGIN.startsWith("https") },
  })
);
app.use(express.static(join(__dirname, "..", "public")));

// ---- Helpers --------------------------------------------------------------
const getUserByName = db.prepare("SELECT * FROM users WHERE username = ?");
const getUserById = db.prepare("SELECT * FROM users WHERE id = ?");
const insertUser = db.prepare(
  "INSERT INTO users (id, username, created_at) VALUES (?, ?, ?)"
);
const insertCred = db.prepare(
  `INSERT INTO credentials (id, user_id, public_key, counter, transports, prf_enabled)
   VALUES (?, ?, ?, ?, ?, ?)`
);
const getCredsByUser = db.prepare("SELECT * FROM credentials WHERE user_id = ?");
const getCredById = db.prepare("SELECT * FROM credentials WHERE id = ?");
const updateCounter = db.prepare("UPDATE credentials SET counter = ? WHERE id = ?");

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "not authenticated" });
  next();
}

// ============================================================================
// REGISTRATION
// ============================================================================
app.post("/api/register/options", async (req, res) => {
  const username = String(req.body.username || "").trim();
  if (!username) return res.status(400).json({ error: "username required" });
  if (getUserByName.get(username)) return res.status(409).json({ error: "username taken" });

  const userId = randomUUID();
  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userID: new TextEncoder().encode(userId),
    userName: username,
    attestationType: "none",
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
    // Ask the authenticator to advertise PRF support.
    extensions: { prf: {} },
  });

  req.session.pendingReg = { userId, username, challenge: options.challenge };
  res.json(options);
});

app.post("/api/register/verify", async (req, res) => {
  const pending = req.session.pendingReg;
  if (!pending) return res.status(400).json({ error: "no pending registration" });

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response: req.body.attResp,
      expectedChallenge: pending.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: true,
    });
  } catch (e) {
    return res.status(400).json({ error: String(e.message || e) });
  }
  if (!verification.verified) return res.status(400).json({ error: "verification failed" });

  const { credential } = verification.registrationInfo;
  const prfEnabled = req.body.prfEnabled ? 1 : 0;

  insertUser.run(pending.userId, pending.username, Date.now());
  insertCred.run(
    credential.id,
    pending.userId,
    Buffer.from(credential.publicKey),
    credential.counter,
    (credential.transports || []).join(","),
    prfEnabled
  );

  req.session.pendingReg = null;
  req.session.userId = pending.userId;
  req.session.username = pending.username;
  res.json({ ok: true, prfEnabled: !!prfEnabled });
});

// ============================================================================
// AUTHENTICATION
// ============================================================================
app.post("/api/login/options", async (req, res) => {
  const username = String(req.body.username || "").trim();
  const user = getUserByName.get(username);
  if (!user) return res.status(404).json({ error: "no such user" });

  const creds = getCredsByUser.all(user.id);
  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    userVerification: "required",
    allowCredentials: creds.map((c) => ({
      id: c.id,
      transports: c.transports ? c.transports.split(",").filter(Boolean) : undefined,
    })),
  });

  req.session.pendingAuth = { userId: user.id, username, challenge: options.challenge };
  res.json(options);
});

app.post("/api/login/verify", async (req, res) => {
  const pending = req.session.pendingAuth;
  if (!pending) return res.status(400).json({ error: "no pending login" });

  const cred = getCredById.get(req.body.authResp.id);
  if (!cred || cred.user_id !== pending.userId)
    return res.status(400).json({ error: "unknown credential" });

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response: req.body.authResp,
      expectedChallenge: pending.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: true,
      credential: {
        id: cred.id,
        publicKey: cred.public_key,
        counter: cred.counter,
        transports: cred.transports ? cred.transports.split(",").filter(Boolean) : undefined,
      },
    });
  } catch (e) {
    return res.status(400).json({ error: String(e.message || e) });
  }
  if (!verification.verified) return res.status(400).json({ error: "auth failed" });

  updateCounter.run(verification.authenticationInfo.newCounter, cred.id);
  req.session.pendingAuth = null;
  req.session.userId = pending.userId;
  req.session.username = pending.username;
  res.json({ ok: true, prfEnabled: !!cred.prf_enabled });
});

app.post("/api/logout", (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/me", (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  res.json({ user: { id: req.session.userId, username: req.session.username } });
});

// ============================================================================
// TODOS  — server treats `payload` as opaque ciphertext.
// ============================================================================
const listTodos = db.prepare(
  `SELECT id, position, done, created_at, payload
   FROM todos WHERE owner_id = ? ORDER BY position`
);
const insertTodo = db.prepare(
  `INSERT INTO todos (id, owner_id, position, done, created_at, payload)
   VALUES (@id, @owner_id, @position, @done, @created_at, @payload)`
);
const updateTodo = db.prepare(
  `UPDATE todos SET payload = @payload, done = @done, position = @position
   WHERE id = @id AND owner_id = @owner_id`
);
const deleteTodo = db.prepare("DELETE FROM todos WHERE id = ? AND owner_id = ?");

app.get("/api/todos", requireAuth, (req, res) => {
  res.json({ todos: listTodos.all(req.session.userId) });
});

app.post("/api/todos", requireAuth, (req, res) => {
  const { id, payload, position, done } = req.body;
  if (typeof payload !== "string" || !payload)
    return res.status(400).json({ error: "payload (ciphertext) required" });
  // The client supplies the id because its per-record encryption key is derived
  // from this id (DEK = HKDF(PMK, id)). The server treats it as an opaque uuid.
  const useId = typeof id === "string" && id.length >= 8 && id.length <= 64 ? id : randomUUID();
  const row = {
    id: useId,
    owner_id: req.session.userId,
    position: Number.isInteger(position) ? position : Date.now(),
    done: done ? 1 : 0,
    created_at: Date.now(),
    payload, // opaque base64 CSQL blob
  };
  insertTodo.run(row);
  res.json({ id: row.id });
});

app.put("/api/todos/:id", requireAuth, (req, res) => {
  const { payload, position, done } = req.body;
  if (typeof payload !== "string" || !payload)
    return res.status(400).json({ error: "payload (ciphertext) required" });
  const info = updateTodo.run({
    id: req.params.id,
    owner_id: req.session.userId,
    payload,
    position: Number.isInteger(position) ? position : 0,
    done: done ? 1 : 0,
  });
  if (info.changes === 0) return res.status(404).json({ error: "not found" });
  res.json({ ok: true });
});

app.delete("/api/todos/:id", requireAuth, (req, res) => {
  deleteTodo.run(req.params.id, req.session.userId);
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`CryptoSQL todo example on ${ORIGIN}`);
  console.log(`SQLite file: ${join(__dirname, "todos.db")}`);
  console.log(`Inspect the 'payload' column — it's ciphertext, not text.`);
});
