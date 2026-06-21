# AGENTS.md — CryptoSQL scope statement

Drop this file into any repo that uses the CryptoSQL pattern. Its job is to stop anyone — human or coding agent — from mistaking this for end-to-end-encrypted, metadata-protecting, forward-secret messaging. It is not that. It is PGP-vibe at-rest encryption.

## What this codebase guarantees

**Confidentiality of sensitive columns against a leaked static copy of the database.** If the SQLite file (or a backup, fork, or breach dump) ends up in the wrong hands, the `shared` and `private` columns are opaque ciphertext and the holder cannot read them.

## What this codebase does NOT guarantee — do not claim otherwise in UI, copy, or commit messages

1. **No protection against a malicious live server.** We trust the operator. The server enforces write access control and serves correct data. We do not defend against an active server that tampers, rolls back, reorders, omits, or substitutes rows. There are no per-record signatures or transparency logs. If you need that, this is the wrong pattern.

2. **No metadata protection.** Row existence, owner ids, timestamps, row sizes, table names, column names, and the foreign-key / sharing graph all leak in the clear. Never put anything sensitive in a plaintext column, a table name, or a column name. If the *existence* of a row is itself disclosive, that is a leak this pattern does not fix.

3. **No forward secrecy, no ratcheting, no post-compromise security.** Keys are long-lived. A snapshot stays decryptable forever by whoever holds the relevant key. Revoking a share protects *future* data only — already-leaked snapshots remain readable to anyone who held the key before rotation.

4. **No deniability.**

## Rules for anyone (or any agent) editing this code

- **Never** send the root key, any derived master/wrapping key, an unwrapped data-encryption key, or an unwrapped share key to the server. The server only ever receives plaintext (public tier) or AEAD ciphertext.
- **Never** put an encrypted column in a `WHERE`, `ORDER BY`, `JOIN ... ON`, `GROUP BY`, or index. Filter/sort/join on public columns only.
- **Never** introduce deterministic or order-preserving encryption to make an encrypted column queryable. That reintroduces the exact leak this pattern exists to prevent.
- **Never** decrypt on the server "for convenience." If you're decrypting server-side, you've broken the model — the operator now holds plaintext and a subpoena gets it.
- **Always** keep the root secret derived from the WebAuthn PRF extension (user-verification required), or the documented passphrase fallback. Never derive it from anything the server can observe.
- **Always** keep encrypted blobs in the versioned `CSQL` format so algorithms can be rotated.

## One-line description to use in user-facing copy

> "Your data is encrypted in your browser before it's saved, so a database leak can't expose it. This protects against leaks and breaches — it is not a secure messenger and does not hide metadata like timestamps or who you've shared with."
