# CryptoSQL

**Application-layer field encryption for apps that assume the database will leak.**

CryptoSQL is not a library you install. It's a small, opinionated **design pattern** plus a reference implementation. The idea fits in one sentence:

> Encrypt sensitive columns on the client so that a leaked copy of your database is useless to whoever holds it — without trying to be Signal.

## The threat model (read this first)

CryptoSQL defends against **one** thing: **a static copy of your data-at-rest ending up somewhere it shouldn't.**

That copy might leak because:

- your hosting provider misconfigured a bucket and made the SQLite file world-readable,
- someone forked/cloned a publicly hosted instance,
- a breach dumped the database,
- a government served your operator a subpoena for the raw bytes.

In all of these, the adversary holds **bytes**. They do not hold a live, malicious server.

### What CryptoSQL explicitly does NOT defend against

- **A malicious server operator.** You *trust* your operator's intent and integrity. The server enforces write access control, serves the right rows, and doesn't tamper. CryptoSQL does **not** stop an active server from rolling back, omitting, reordering, or substituting ciphertext. If that's your threat model, you want Mylar/CryptDB/E2EE-with-transparency, not this.
- **Metadata.** Row existence, timestamps, sizes, table/column names, and the foreign-key graph leak in the clear. Don't put anything load-bearing in a plaintext column or a table name.
- **Forward secrecy, ratcheting, deniability.** There's no key rotation per message, no double ratchet. A leaked snapshot stays decryptable by anyone who holds the relevant key, forever.

This is a **PGP vibe, not a Signal vibe.** Strong crypto, honest scope. We optimise for *fast to build* and *a leak doesn't doom your users*.

## Why this is worth doing

The honest-but-curious encrypted-database literature (CryptDB, Mylar) fights a *curious or active server* while keeping the database queryable server-side. That ambition is where those systems got broken — deterministic and order-preserving encryption leak equality and order, and active servers defeat access-control crypto.

CryptoSQL refuses to play that game. We **never query ciphertext server-side.** Encrypted fields are opaque blobs. We fetch them, decrypt on the client, and that's it. By giving up server-side queryability on encrypted columns, we delete the entire attack surface those systems died on.

The payoff:

- **Leaks become non-events** for encrypted tiers.
- **Subpoena-resistance**: the operator literally cannot produce plaintext for private columns.
- **GDPR crypto-shredding**: erasure = key deletion.
- **Auditability**: the security story is "is the blob opaque and is the key custody sane," not "have we modelled every inference attack."

## The three-tier column model

Every column is rated:

| Tier | Stored as | Who can read | Leak exposure |
|------|-----------|--------------|---------------|
| **public** | plaintext | everyone | full (accepted) |
| **shared** | ciphertext under a shared symmetric key, key-wrapped to each member | members of the share | ciphertext only |
| **private** | ciphertext under a key derived from the author's credential | the author only | ciphertext only |

The server stores all three identically as far as it's concerned: bytes in columns. It enforces *who can fetch which rows* (write access control), but it cannot read `shared` or `private` payloads.

## Key custody — the important part

The whole model is only as strong as where the user's root key lives. CryptoSQL's recommended custody:

**The user's root secret is derived inside a WebAuthn authenticator (passkey) via the PRF extension, gated by user verification.**

- The passkey private key never leaves the secure enclave / authenticator.
- We use the WebAuthn **PRF extension** (`hmac-secret` at the CTAP layer) to deterministically derive a stable 32-byte secret from the credential + an app-supplied salt.
- That secret is fed through HKDF to derive data-encryption keys.
- Nothing exportable or phishable sits at rest in the browser. The root secret only materialises transiently after a successful user-verified passkey assertion.

See `CRYPTOSQL.md` for the full key hierarchy and `cryptosql-sqlite.md` for schema patterns.

## Repository contents

- `CRYPTOSQL.md` — the framework spec: key hierarchy, tiers, envelope encryption, sharing, revocation, crypto-shredding.
- `cryptosql-sqlite.md` — how to model the three tiers in SQLite, schema patterns, what to index, what never to index.
- `AGENTS.md` — the canonical scope/threat-model statement to drop into any repo using this pattern, so nobody mistakes it for E2EE.
- `example-todo/` — a runnable Node + Express + SQLite + vanilla-JS todo app. Passkey login, per-user todos, encrypted at the front-end so the server never sees todo text.

## Quick start (example app)

```bash
cd example-todo
npm install
npm start
# open http://localhost:3000
```

Register a passkey, add some todos, then inspect `example-todo/server/todos.db` — the `payload` column is ciphertext.
