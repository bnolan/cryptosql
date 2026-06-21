// cryptosql.js — client-side crypto for the CryptoSQL pattern.
//
// Everything in this file runs in the browser. None of these keys or secrets
// ever reach the server. The server only receives the base64 CSQL blobs that
// `seal()` produces and hands them back verbatim to `open()`.
//
// Key derivation:
//   WebAuthn PRF output (32B, never leaves device control)
//     --HKDF--> Root Key
//       --HKDF(info=private/v1)--> Private Master Key (PMK)
//         --HKDF(info=dek/v1 || recordId)--> per-record AES-256-GCM DEK
//
// We use the deterministic per-record DEK approach (CRYPTOSQL.md §5.1) so we
// don't have to store wrapped DEKs for this simple single-user-data demo.

const enc = new TextEncoder();
const dec = new TextDecoder();

const PRF_SALT = enc.encode("cryptosql/prf/v1"); // app-wide, stable salt for PRF eval

// ---- base64 helpers (blob <-> string) -------------------------------------
function b64encode(bytes) {
  let bin = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}
function b64decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---- HKDF -----------------------------------------------------------------
async function hkdf(ikm, info, length = 32) {
  const base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: enc.encode(info),
    },
    base,
    length * 8
  );
  return new Uint8Array(bits);
}

// ============================================================================
// CryptoSQL session: holds the in-memory root + master keys for this tab.
// Destroyed on logout / tab close. Never persisted.
// ============================================================================
export class CryptoSession {
  #pmk = null; // Private Master Key (raw bytes)

  get unlocked() {
    return this.#pmk !== null;
  }

  // Derive the in-memory keys from a WebAuthn PRF result (32 raw bytes).
  async unlockFromPRF(prfBytes) {
    const rootKey = await hkdf(prfBytes, "cryptosql/root/v1");
    this.#pmk = await hkdf(rootKey, "cryptosql/private/v1");
  }

  lock() {
    if (this.#pmk) this.#pmk.fill(0);
    this.#pmk = null;
  }

  // Per-record AES-256-GCM key, deterministic from PMK + record id.
  async #recordKey(recordId) {
    if (!this.#pmk) throw new Error("session locked");
    const raw = await hkdf(this.#pmk, "cryptosql/dek/v1:" + recordId);
    return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]);
  }

  // seal(): plaintext object -> base64 CSQL blob (TIER = private).
  async seal(recordId, plainObj) {
    const key = await this.#recordKey(recordId);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const pt = enc.encode(JSON.stringify(plainObj));
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pt)
    );

    // blob = magic(4) "CSQL" || ver(1)=1 || tier(1)=2(private) || iv(12) || ct+tag
    const magic = enc.encode("CSQL");
    const blob = new Uint8Array(4 + 1 + 1 + 12 + ct.length);
    blob.set(magic, 0);
    blob[4] = 0x01; // version
    blob[5] = 0x02; // tier: private
    blob.set(iv, 6);
    blob.set(ct, 18);
    return b64encode(blob);
  }

  // open(): base64 CSQL blob -> plaintext object.
  async open(recordId, blobB64) {
    const blob = b64decode(blobB64);
    if (dec.decode(blob.slice(0, 4)) !== "CSQL") throw new Error("bad magic");
    if (blob[4] !== 0x01) throw new Error("unknown version");
    const iv = blob.slice(6, 18);
    const ct = blob.slice(18);
    const key = await this.#recordKey(recordId);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
    return JSON.parse(dec.decode(pt));
  }
}

// ============================================================================
// WebAuthn helpers — registration, login, and PRF evaluation.
// ============================================================================

// base64url <-> bytes, for WebAuthn wire format.
function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return b64decode(s);
}
function bytesToB64url(bytes) {
  return b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Convert server-issued PublicKeyCredentialCreationOptions JSON into the
// ArrayBuffer-laden object the WebAuthn API expects.
function prepCreationOptions(opts) {
  opts.challenge = b64urlToBytes(opts.challenge);
  opts.user.id = b64urlToBytes(opts.user.id);
  if (opts.excludeCredentials)
    opts.excludeCredentials = opts.excludeCredentials.map((c) => ({
      ...c,
      id: b64urlToBytes(c.id),
    }));
  return opts;
}
function prepRequestOptions(opts) {
  opts.challenge = b64urlToBytes(opts.challenge);
  if (opts.allowCredentials)
    opts.allowCredentials = opts.allowCredentials.map((c) => ({
      ...c,
      id: b64urlToBytes(c.id),
    }));
  return opts;
}

// Serialize a credential (registration) back to the JSON the server verifies.
function regCredToJSON(cred) {
  const r = cred.response;
  return {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    type: cred.type,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: bytesToB64url(r.clientDataJSON),
      attestationObject: bytesToB64url(r.attestationObject),
      transports: r.getTransports ? r.getTransports() : [],
    },
  };
}
function authCredToJSON(cred) {
  const r = cred.response;
  return {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    type: cred.type,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: bytesToB64url(r.clientDataJSON),
      authenticatorData: bytesToB64url(r.authenticatorData),
      signature: bytesToB64url(r.signature),
      userHandle: r.userHandle ? bytesToB64url(r.userHandle) : null,
    },
  };
}

const api = (path, body) =>
  fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(body || {}),
  }).then(async (r) => {
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || "request failed");
    return j;
  });

// Register a new passkey. Returns { prfEnabled }.
export async function register(username) {
  const opts = prepCreationOptions(await api("/api/register/options", { username }));
  // Request PRF support at creation (some authenticators report it here).
  opts.extensions = { ...(opts.extensions || {}), prf: {} };
  const cred = await navigator.credentials.create({ publicKey: opts });
  const ext = cred.getClientExtensionResults();
  const prfEnabled = !!(ext.prf && ext.prf.enabled);
  const out = await api("/api/register/verify", {
    attResp: regCredToJSON(cred),
    prfEnabled,
  });
  return { prfEnabled: out.prfEnabled };
}

// Log in, AND evaluate PRF in the same assertion to derive the root secret.
// Returns { session: CryptoSession, prfAvailable: boolean }.
export async function login(username) {
  const opts = prepRequestOptions(await api("/api/login/options", { username }));
  // Ask for PRF evaluation against our fixed salt.
  opts.extensions = { ...(opts.extensions || {}), prf: { eval: { first: PRF_SALT } } };

  const cred = await navigator.credentials.get({ publicKey: opts });
  await api("/api/login/verify", { authResp: authCredToJSON(cred) });

  const ext = cred.getClientExtensionResults();
  const prfResult = ext.prf && ext.prf.results && ext.prf.results.first;

  const session = new CryptoSession();
  if (prfResult) {
    await session.unlockFromPRF(new Uint8Array(prfResult));
    return { session, prfAvailable: true };
  }
  // Fallback path would go here (passphrase -> Argon2id -> root). Out of scope
  // for this demo; we surface the lack of PRF to the UI instead.
  return { session, prfAvailable: false };
}

export async function logout() {
  await api("/api/logout", {});
}
export async function me() {
  const r = await fetch("/api/me", { credentials: "same-origin" });
  return (await r.json()).user;
}
