import { enc, dec } from "./dom";

const PBKDF2_ITERATIONS = 600000; // OWASP recommendation for PBKDF2-HMAC-SHA256
// a raw AES-256 key in a link: 32 bytes = exactly 43 base64url chars, no padding
export const KEY_B64U = /^[A-Za-z0-9_-]{43}$/;

export function b64uFromBytes(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function bytesFromB64u(str: string): Uint8Array<ArrayBuffer> {
  const norm = str.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "");
  let padded = norm;
  while (padded.length % 4) padded += "=";
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export type AesKey = CryptoKey;

export interface Sealed {
  iv: Uint8Array<ArrayBuffer>;
  ct: Uint8Array<ArrayBuffer>;
}

export async function sealBytes(key: AesKey, plain: Uint8Array<ArrayBuffer>): Promise<Sealed> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain);
  return { iv, ct: new Uint8Array(ct) };
}

export async function openBytes(
  key: AesKey,
  iv: Uint8Array<ArrayBuffer>,
  ct: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return new Uint8Array(pt);
}

export async function randomKey(): Promise<{ key: AesKey; keyB64: string }> {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  return {
    key: await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]),
    keyB64: b64uFromBytes(raw),
  };
}

// pre-baked keys (reverse-share uplinks) arrive as a fragment string
export async function importKeyB64u(keyB64: string): Promise<AesKey> {
  return crypto.subtle.importKey("raw", bytesFromB64u(keyB64), "AES-GCM", false, ["encrypt"]);
}

// PBKDF2-HMAC-SHA256 key material: deriveKey imports it as the AES key, drop
// links also hash it into their drop proof (one 600k derivation for both)
export async function deriveBytes(passphrase: string, salt: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const base = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, base, 256);
  return new Uint8Array(bits);
}

// AES-256-GCM key from derived bytes - byte-identical to deriving it directly
export function passKey(raw: Uint8Array<ArrayBuffer>): Promise<AesKey> {
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function deriveKey(passphrase: string, salt: Uint8Array<ArrayBuffer>): Promise<AesKey> {
  return passKey(await deriveBytes(passphrase, salt));
}

// drop proof: SHA-256 over a label and the uplink key bytes. The owner sends
// it when creating a drop link, senders with every upload; the server keeps
// only its hash. It proves the intact link (or the passphrase) without
// revealing the key - which is what lets drop links pass a locked instance.
export async function dropProof(raw: Uint8Array<ArrayBuffer>): Promise<string> {
  const label = enc.encode("zeropaste-drop-v1");
  const msg = new Uint8Array(label.length + raw.length);
  msg.set(label);
  msg.set(raw, label.length);
  return b64uFromBytes(new Uint8Array(await crypto.subtle.digest("SHA-256", msg)));
}

export async function seal(key: AesKey, text: string): Promise<string> {
  const { iv, ct } = await sealBytes(key, enc.encode(text));
  return b64uFromBytes(new Uint8Array([...iv, ...ct]));
}

export async function open_(payloadB64: string, key: AesKey): Promise<string> {
  const buf = bytesFromB64u(payloadB64);
  const pt = await openBytes(key, buf.subarray(0, 12), buf.subarray(12));
  return dec.decode(pt);
}

export const siteKey = {
  get(): string {
    try {
      return sessionStorage.getItem("zp.siteKey") ?? "";
    } catch {
      return "";
    }
  },
  set(v: string): void {
    sessionStorage.setItem("zp.siteKey", v); // per tab, never localStorage, never a cookie
  },
  clear(): void {
    sessionStorage.removeItem("zp.siteKey");
  },
};
