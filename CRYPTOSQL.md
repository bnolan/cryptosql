# CRYPTOSQL.md — Framework Specification

This document specifies the CryptoSQL pattern: the key hierarchy, the three-tier column model, envelope encryption for sharing, revocation semantics, and crypto-shredding. It is implementation-agnostic; `cryptosql-sqlite.md` covers the SQLite specifics and `example-todo/` is a concrete instance.

---

## 1. Recap of scope

CryptoSQL provides **confidentiality of data-at-rest against exfiltration of a static snapshot.** It assumes a trusted-but-fallible operator: the server is honest, enforces write access control, and serves correct data, but may leak its storage. CryptoSQL does **not** provide integrity/authenticity against an active malicious server, forward secrecy, or metadata protection. See `AGENTS.md` for the canonical statement.

Design rule that makes the whole thing tractable: **encrypted columns are never queried server-side.** They are opaque blobs fetched by row id / owner id and decrypted on the client.

---

## 2. Cryptographic primitives

Use boring, well-supported primitives available in the WebCrypto API:

- **AEAD:** AES-256-GCM. 96-bit random IV per encryption. The 128-bit auth tag gives you tamper-evidence *of the blob* for free (useful against accidental corruption / bit-flips, not against your trusted server).
- **KDF:** HKDF-SHA-256 for deriving sub-keys from the root secret.
- **Key wrapping:** AES-256-GCM (treat the wrapped key as plaintext to be AEAD-encrypted under the wrapping key). AES-KW is fine too but GCM is simpler with WebCrypto and gives you an auth tag.
- **Root secret:** WebAuthn PRF extension output (32 bytes), see §4.

Avoid: deterministic encryption, order-preserving encryption, anything that lets the server compare or sort ciphertext. We don't need it and it's exactly what leaks.

### 2.1 Canonical blob format

Every encrypted field is stored as a self-describing blob so you can rotate algorithms later:

```
blob = magic(4) || version(1) || tier(1) || keyId(16) || iv(12) || ciphertext+tag(...)
```

- `magic` = `"CSQL"` (0x43 0x53 0x51 0x4C)
- `version` = 0x01
- `tier` = 0x00 public-never-stored-here / 0x01 shared / 0x02 private
- `keyId` = which DEK/share-key encrypted this (so you know what to unwrap)
- `iv` = 96-bit GCM nonce
- rest = AES-GCM output (ciphertext concatenated with 16-byte tag, as WebCrypto returns it)

Store base64 of this in a `TEXT` column, or the raw bytes in a `BLOB` column.

---

## 3. Key hierarchy

```
WebAuthn PRF output (per credential, per salt)      [never persisted]
        │  HKDF-Expand(info="cryptosql/root/v1")
        ▼
Root Key  RK                                         [transient, in-memory only]
        │
        ├── HKDF(info="cryptosql/private/v1")  ──►  Private Master Key  PMK
        │         │  used to wrap/unwrap per-record private DEKs
        │         ▼
        │      Private DEK (per record, random)  ──► encrypts `private` columns
        │
        └── HKDF(info="cryptosql/wrapkey/v1")  ──►  Personal Wrapping Key  PWK
                  │  used to unwrap Share Keys handed to this user
                  ▼
               Share Key  SK_g  (per share group, random, server-stored wrapped-per-member)
                          │
                          ▼
                       encrypts `shared` columns for group g
```

Properties:

- **RK** exists only in memory, only after a user-verified passkey assertion. Never written to disk, never sent to the server.
- **PMK / PWK** are derived from RK on demand; also transient.
- **Private DEKs** are random per record, wrapped under PMK, and the wrapped DEK is stored *next to the ciphertext* (or derived deterministically — see §5.1). The server holds only wrapped DEKs.
- **Share keys** are random per group, wrapped once per member under that member's PWK, stored server-side in a `share_grants` table. The server holds only wrapped share keys.

The server never holds RK, PMK, PWK, an unwrapped DEK, or an unwrapped share key. Everything it stores is either plaintext (public tier) or AEAD ciphertext.

---

## 4. Root secret from WebAuthn (PRF)

### 4.1 Why PRF, not the passkey directly

A WebAuthn private key lives in a secure enclave / authenticator and **only signs challenges** — you cannot use it to decrypt arbitrary data, and you cannot export it. So you can't "decrypt with your passkey." What you *can* do is use the **PRF extension** (backed by CTAP2 `hmac-secret`): the authenticator computes a deterministic HMAC over an app-supplied salt using a per-credential secret that never leaves the device, and returns 32 bytes. Same salt + same credential + successful user verification ⇒ same 32 bytes, every time, on that authenticator.

That 32-byte output is your root secret. It is:

- **stable** (so you can re-derive keys across sessions/devices that sync the passkey),
- **non-exportable in origin** (only materialises after a UV-gated assertion),
- **per-origin** (WebAuthn is origin-scoped; phishing a different origin yields different output).

### 4.2 Registration

```js
const cred = await navigator.credentials.create({
  publicKey: {
    rp: { name: "CryptoSQL Todo", id: location.hostname },
    user: { id: userIdBytes, name: email, displayName: email },
    challenge: serverChallenge,             // from server, single-use
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    authenticatorSelection: { userVerification: "required", residentKey: "required" },
    extensions: { prf: {} },                // request PRF support
  },
});
// Check cred.getClientExtensionResults().prf?.enabled === true
```

If `prf.enabled` is not true, this authenticator can't do PRF — see §4.4 fallback.

### 4.3 Deriving the root secret at login

```js
const PRF_SALT = new TextEncoder().encode("cryptosql/prf/v1"); // app-wide, stable
const assertion = await navigator.credentials.get({
  publicKey: {
    challenge: serverChallenge,
    userVerification: "required",
    extensions: { prf: { eval: { first: PRF_SALT } } },
  },
});
const prf = assertion.getClientExtensionResults().prf.results.first; // ArrayBuffer, 32 bytes
const RK = await hkdf(prf, "cryptosql/root/v1");                     // your Root Key
```

The server still verifies the assertion signature for authentication as normal. The PRF output is consumed **only on the client** and never transmitted.

### 4.4 Fallback for non-PRF authenticators

If PRF is unavailable, fall back to a **passphrase-derived root** using Argon2id (via a WASM build) or, at minimum, PBKDF2-SHA-256 with a high iteration count and a server-stored random salt. This is weaker (phishable, depends on passphrase entropy) and should be flagged in the UI. Prefer PRF; treat passphrase as the compatibility floor. Never derive the root from anything the server can see.

### 4.5 Multi-device

Passkeys that sync (iCloud Keychain, Google Password Manager) carry the PRF capability with them, so the same root secret is derivable on all synced devices — no key transfer needed. For non-syncing authenticators (e.g. hardware keys), enrol each as an additional credential and **wrap the root secret to each one**: store, server-side, `RK` encrypted under a key derived from each credential's PRF output. This is the same envelope pattern used for sharing, applied to the user's own devices.

---

## 5. The private tier

`private` columns are readable only by their author.

1. Generate a random **Private DEK** per record.
2. Encrypt the field with the DEK (AES-GCM, fresh IV).
3. Wrap the DEK under **PMK** (AES-GCM) and store the wrapped DEK alongside the ciphertext.

On read: fetch row → unwrap DEK with PMK → decrypt field.

### 5.1 Optional: deterministic per-record DEK

To avoid storing a wrapped DEK per record, derive it deterministically:

```
DEK_record = HKDF(PMK, info = "cryptosql/dek/v1" || record_uuid)
```

Now you store no wrapped DEK — just the ciphertext — because the DEK is reproducible from PMK + the record's (public) UUID. Trade-off: you can't rotate a single record's DEK without changing its UUID. Fine for most apps; the example app uses this approach for simplicity.

---

## 6. The shared tier — envelope encryption

`shared` columns are readable by a group.

1. Each share group `g` has a random **Share Key** `SK_g`.
2. `shared` fields for that group are encrypted under `SK_g`.
3. For each member `m`, store `wrap(SK_g, PWK_m)` in a `share_grants(group_id, member_id, wrapped_key, key_id)` table.

To read shared data, member `m`:
- fetches their grant row, unwraps `SK_g` with their `PWK`,
- decrypts the shared columns.

To **share** with a new member: the sharer (who holds `SK_g`) wraps it under the new member's **PWK_public-half**. Since PWK is symmetric and derived from the member's private root, the sharer can't compute PWK_m directly. Two standard options:

- **(a) Hybrid wrap (recommended):** give each user an asymmetric *wrapping keypair* whose private half is derived from RK (`HKDF → seed → X25519`) and whose public half is published server-side. The sharer wraps `SK_g` to the recipient's public X25519 key (ECDH + HKDF + AES-GCM, i.e. an ECIES-style seal). Only the recipient's RK can unwrap. This is the clean way and is what real systems (Bitwarden org keys, etc.) do.
- **(b) Server-mediated re-wrap:** not allowed — the server never sees `SK_g` in the clear. Don't do this.

So in practice the shared tier uses an **X25519 wrapping keypair per user**, public half published, private half RK-derived. Update §3's hierarchy accordingly: PWK becomes an X25519 keypair seed rather than a symmetric key.

---

## 7. Revocation

Removing member `m` from group `g`:

1. Delete `m`'s grant row.
2. **Rotate** `SK_g` → `SK_g'`: generate a new share key, re-encrypt the group's shared columns under `SK_g'` (this requires a member who can still read them to do the re-encryption client-side, or a re-encryption job run under a member's session), and re-wrap `SK_g'` to all remaining members.

**Honest UI requirement:** revocation does **not** retroactively protect data in already-leaked snapshots. Anyone who held `SK_g` before rotation can still read any snapshot taken before rotation. If your UI's "remove" button implies retroactive secrecy, it's lying. Say "removes future access."

---

## 8. Crypto-shredding (GDPR erasure)

To erase a user's private data: delete the path to their keys.

- For PRF-rooted keys, you can't delete the authenticator-side secret, but you can delete every **server-side artefact** that lets keys be used: the user's published wrapping public key, their share grants, and — if you store a passphrase-wrapped root fallback — that wrapped blob.
- More robustly, for per-record data you control, store records under a per-user **erasure key**: an extra AES key wrapped to the user and *also* held server-side encrypted, such that deleting the server-side wrapped erasure key renders the records undecryptable even by the user. This gives you a hard "erase = key deletion" lever.

Document which tiers are crypto-shreddable. Public columns are not — they're plaintext personal data and you erase them by deletion like normal.

---

## 9. What to put in which tier — guidance

- **public:** anything you'd be fine seeing on the front page of a leak. Sort keys, non-sensitive flags, created-at if timestamps aren't sensitive.
- **private:** default for anything personal and un-shared. Note text, health values, journal entries.
- **shared:** collaborative content with a defined member set.

Remember the metadata caveat: even for private/shared, the *fact a row exists*, its *owner id*, its *timestamps*, and its *size* are visible. If row existence itself is sensitive (e.g. "this user has a record in the `hiv_treatment` table"), that's a metadata leak CryptoSQL does not fix — restructure the schema so table membership isn't disclosive, or accept it explicitly.

---

## 10. Implementation checklist

- [ ] All sensitive columns encrypted client-side before they reach the server.
- [ ] Server never receives RK, PMK, PWK seed, unwrapped DEK, or unwrapped share key.
- [ ] Encrypted columns are never used in `WHERE` / `ORDER BY` / `JOIN` predicates.
- [ ] Root secret derived from WebAuthn PRF (UV required), passphrase fallback flagged.
- [ ] Blob format is versioned (§2.1) so you can rotate algorithms.
- [ ] Revocation rotates the share key and re-wraps; UI says "future access only."
- [ ] `AGENTS.md` scope statement present so nobody mistakes this for E2EE.
- [ ] Metadata exposure documented for your specific schema.
