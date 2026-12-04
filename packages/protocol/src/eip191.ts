/**
 * EIP-191 personal_sign over secp256k1: the only signing Memora needs.
 *
 * Replaces ethers (16 MB installed) with @noble/curves + @noble/hashes, the
 * audited libraries ethers itself is built on. Signatures and recovered
 * addresses are byte-identical to ethers v6 Wallet.signMessage / verifyMessage,
 * including which signature encodings are accepted (eip191.test.ts checks
 * this against ethers directly).
 */
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";

type Message = string | Uint8Array;

const PREFIX = "\x19Ethereum Signed Message:\n";

/** keccak256("\x19Ethereum Signed Message:\n" + len + message); strings are UTF-8. */
export function hashPersonalMessage(message: Message): Uint8Array {
  const bytes = typeof message === "string" ? utf8ToBytes(message) : message;
  const prefix = utf8ToBytes(PREFIX + String(bytes.length));
  const data = new Uint8Array(prefix.length + bytes.length);
  data.set(prefix);
  data.set(bytes, prefix.length);
  return keccak_256(data);
}

function strip0x(value: string): string {
  return value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value;
}

function parseHex(value: string, what: string): Uint8Array {
  const body = strip0x(value);
  if (body.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(body)) {
    throw new Error(`invalid ${what}: not hex`);
  }
  return hexToBytes(body.toLowerCase());
}

function parsePrivateKey(privateKey: string): Uint8Array {
  const key = parseHex(privateKey, "private key");
  if (key.length !== 32) throw new Error("invalid private key: must be 32 bytes");
  if (!secp256k1.utils.isValidPrivateKey(key)) throw new Error("invalid private key: out of range");
  return key;
}

/** EIP-55 mixed-case checksum. */
function toChecksumAddress(addressHex: string): string {
  const lower = addressHex.toLowerCase();
  const hash = bytesToHex(keccak_256(utf8ToBytes(lower)));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

function addressFromPublicKey(uncompressed: Uint8Array): string {
  // Drop the 0x04 prefix; the address is the last 20 bytes of keccak256(X || Y).
  return toChecksumAddress(bytesToHex(keccak_256(uncompressed.slice(1)).slice(-20)));
}

/** Checksummed address for a hex private key (with or without 0x). */
export function addressFromPrivateKey(privateKey: string): string {
  return addressFromPublicKey(secp256k1.getPublicKey(parsePrivateKey(privateKey), false));
}

/** A new random private key, 0x-prefixed hex. */
export function createRandomPrivateKey(): string {
  return "0x" + bytesToHex(secp256k1.utils.randomPrivateKey());
}

/**
 * EIP-191 personal_sign. Returns 0x r || s || v (v = 27/28), low-s,
 * deterministic (RFC 6979), the same bytes ethers Wallet.signMessage returns.
 * Pass digests as bytes: a hex string is signed as text.
 */
export function signPersonalMessage(privateKey: string, message: Message): string {
  const sig = secp256k1.sign(hashPersonalMessage(message), parsePrivateKey(privateKey), { lowS: true });
  return "0x" + sig.toCompactHex() + (sig.recovery ? "1c" : "1b");
}

/** ethers Signature.getNormalizedV, returned as y parity. */
function parityFromV(v: number): 0 | 1 {
  if (v === 0 || v === 27) return 0;
  if (v === 1 || v === 28) return 1;
  if (v < 35) throw new Error("invalid signature: v");
  return v & 1 ? 0 : 1; // EIP-155: odd v means parity 0
}

/**
 * Address that produced an EIP-191 signature over `message`. Accepts what
 * ethers verifyMessage accepts: 65 bytes with v in {0, 1, 27, 28} or EIP-155,
 * or 64-byte EIP-2098 compact; rejects an s with its top bit set. Throws on
 * invalid input. This proves who signed, not that they are authorized:
 * compare against an expected signer.
 */
export function recoverPersonalSigner(message: Message, signature: string): string {
  const bytes = parseHex(signature, "signature");
  let r: Uint8Array;
  let s: Uint8Array;
  let parity: 0 | 1;
  if (bytes.length === 65) {
    r = bytes.slice(0, 32);
    s = bytes.slice(32, 64);
    parity = parityFromV(bytes[64]);
  } else if (bytes.length === 64) {
    r = bytes.slice(0, 32);
    s = bytes.slice(32, 64);
    parity = s[0] & 0x80 ? 1 : 0;
    s[0] &= 0x7f;
  } else {
    throw new Error("invalid signature: length");
  }
  if (s[0] & 0x80) throw new Error("invalid signature: non-canonical s");
  const compact = new Uint8Array(64);
  compact.set(r);
  compact.set(s, 32);
  const point = secp256k1.Signature.fromCompact(compact)
    .addRecoveryBit(parity)
    .recoverPublicKey(hashPersonalMessage(message));
  return addressFromPublicKey(point.toRawBytes(false));
}
