# cryptosql-sqlite.md — CryptoSQL on SQLite

SQLite is the ideal CryptoSQL backend precisely because it's a single file: the unit that leaks is exactly the unit you're protecting. This doc covers schema patterns, what to index, and the SQLite-specific gotchas.

---

## 1. The golden rule restated for SQL

> **Encrypted columns are opaque blobs. They never appear in `WHERE`, `ORDER BY`, `JOIN ... ON`, `GROUP BY`, or any index.**

Everything you filter, sort, or join on must be a **public** column. If you find yourself wanting to query an encrypted value, either (a) promote a non-sensitive derivative to a public column, or (b) accept doing the filtering client-side after decrypting a fetched set. Do **not** reach for deterministic encryption to make it queryable — that reintroduces the exact leak CryptoSQL exists to avoid.

---

## 2. Column typing convention

Make the tier legible in the schema itself. A simple convention: suffix or comment every column with its tier.

```sql
CREATE TABLE todos (
  id           TEXT PRIMARY KEY,          -- public (uuid)
  owner_id     TEXT NOT NULL,             -- public (fk to users)
  position     INTEGER NOT NULL,          -- public (sort key)
  done         INTEGER NOT NULL DEFAULT 0,-- public (filterable flag)
  created_at   INTEGER NOT NULL,          -- public (metadata, accepted leak)
  payload      TEXT NOT NULL              -- private (CSQL blob: encrypted {text})
);

CREATE INDEX idx_todos_owner ON todos(owner_id, position); -- only public cols
```

Note what's public and why: `done` is a flag we accept leaking so the server can filter completed/active without decrypting. `position` lets the server return todos in order. The actual `text` lives encrypted inside `payload`. If `done`-ness is itself sensitive in your app, move it into the payload and accept you can't server-side filter on it.

---

## 3. Users and keys tables

```sql
CREATE TABLE users (
  id              TEXT PRIMARY KEY,        -- public
  username        TEXT UNIQUE NOT NULL,    -- public
  -- WebAuthn credential(s) for authentication:
  created_at      INTEGER NOT NULL
);

CREATE TABLE credentials (
  id              TEXT PRIMARY KEY,        -- credential id (public)
  user_id         TEXT NOT NULL REFERENCES users(id),
  public_key      BLOB NOT NULL,           -- COSE pubkey for signature verification (public)
  sign_count      INTEGER NOT NULL,
  prf_enabled     INTEGER NOT NULL DEFAULT 0,
  transports      TEXT
);

-- Published asymmetric wrapping public key, used so others can share TO this user.
-- Private half is RK-derived on the client and never stored.
CREATE TABLE wrap_pubkeys (
  user_id         TEXT PRIMARY KEY REFERENCES users(id),
  x25519_pub      BLOB NOT NULL            -- public
);

-- Share-tier grants: a share key wrapped to a member. Server holds only wrapped keys.
CREATE TABLE share_grants (
  group_id        TEXT NOT NULL,           -- public
  member_id       TEXT NOT NULL REFERENCES users(id),
  wrapped_key     BLOB NOT NULL,           -- SK_g sealed to member's x25519_pub (opaque)
  key_id          TEXT NOT NULL,           -- which SK version (for rotation)
  PRIMARY KEY (group_id, member_id, key_id)
);
```

Everything here is either a public identifier, a public key (safe to leak by definition), or an opaque wrapped key. A full dump of this database reveals the social graph (who shares with whom — metadata, accepted) but no plaintext content and no usable secret.

---

## 4. SQLite-specific notes

### 4.1 BLOB vs TEXT for ciphertext
Either works. `BLOB` storing the raw `CSQL` blob is most compact. `TEXT` storing base64 is easier to eyeball and to ship over JSON without re-encoding. The example app uses base64 `TEXT` because the transport is JSON anyway.

### 4.2 Do NOT rely on SQLite encryption extensions for this
SEE (SQLite Encryption Extension), SQLCipher, etc. encrypt the **whole file at rest with a key the server holds.** That protects against a stolen disk, but the server still decrypts everything to serve it — so a subpoena to the operator, or an attacker with server-process access, gets plaintext. That is a *different and weaker* guarantee than CryptoSQL. You can use SQLCipher *in addition* (defence in depth against raw disk theft), but it is **not** a substitute: CryptoSQL's point is that the server never holds the content key at all.

### 4.3 Triggers / generated columns
Don't write triggers or `GENERATED` columns that derive public data from encrypted payloads — the server can't read the payload, so it can't compute them. All derivation of public-from-private happens client-side before insert.

### 4.4 FTS / search
Full-text search over encrypted columns is out of scope server-side. Options: client-side search over a fetched working set (fine for per-user data like todos), or a separate encrypted search index scheme (blind indexing with HMAC — but that leaks equality, so only for fields where that's acceptable, and document it). For the todo app, client-side filtering is the answer.

### 4.5 Backups and WAL
Remember the leak unit is "any copy of the bytes" — that includes `.db-wal`, `.db-shm`, and your backups. They contain the same ciphertext, which is fine (that's the whole point), but don't accidentally log decrypted values server-side or write them to a temp table. The server should never possess plaintext to begin with, so there's nothing to leak there if you've built it right.

---

## 5. Migration: adding CryptoSQL to an existing plaintext DB

1. Add the new encrypted column(s) alongside the plaintext ones.
2. Ship a client-side migration: on next login, the client reads its own plaintext rows, encrypts them, writes back the blobs.
3. Once a user is migrated, the server nulls/drops the plaintext column for that user.
4. After all active users migrate, drop the plaintext column. Note: **old backups still contain the plaintext** — crypto-shredding only applies going forward. State this.

---

## 6. Minimal query patterns

Fetch a user's todos (server-side, no decryption):
```sql
SELECT id, position, done, created_at, payload
FROM todos
WHERE owner_id = ?            -- public
ORDER BY position;           -- public
```

Insert (payload arrives already-encrypted from the client):
```sql
INSERT INTO todos (id, owner_id, position, done, created_at, payload)
VALUES (?, ?, ?, ?, ?, ?);   -- payload is a CSQL blob the server treats as opaque
```

The server is a dumb pipe for the `payload` column. That's the design.
