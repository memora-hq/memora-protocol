// eip191.ts replaces ethers for personal_sign. ethers stays a devDependency so
// these tests can prove the outputs are identical, byte for byte.
import { randomBytes } from "crypto";
import { describe, expect, it } from "vitest";
import { Signature, Wallet, verifyMessage } from "ethers";
import {
  addressFromPrivateKey,
  createRandomPrivateKey,
  recoverPersonalSigner,
  signPersonalMessage,
} from "./eip191.js";

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex = (n: bigint) => n.toString(16).padStart(64, "0");

function messages(): Array<string | Uint8Array> {
  return [
    new Uint8Array(32).fill(0xab), // the shape every Memora digest has
    randomBytes(32),
    randomBytes(1),
    new Uint8Array(0),
    "hello",
    "unicode ✓ 名前",
    "",
  ];
}

describe("signPersonalMessage", () => {
  it("produces exactly the signature ethers Wallet.signMessage does", async () => {
    for (let i = 0; i < 25; i++) {
      const key = "0x" + randomBytes(32).toString("hex");
      const wallet = new Wallet(key);
      for (const message of messages()) {
        expect(signPersonalMessage(key, message)).toBe(await wallet.signMessage(message));
      }
    }
  });

  it("accepts keys with or without 0x", () => {
    const key = randomBytes(32).toString("hex");
    expect(signPersonalMessage(key, "m")).toBe(signPersonalMessage("0x" + key, "m"));
  });

  it("rejects malformed and out-of-range keys", () => {
    for (const key of ["0x", "0x1234", "0x" + "00".repeat(32), "0x" + hex(N), "0x" + "zz".repeat(32)]) {
      expect(() => signPersonalMessage(key, "m")).toThrow();
    }
  });
});

describe("addressFromPrivateKey", () => {
  it("matches ethers, EIP-55 checksummed", () => {
    for (let i = 0; i < 25; i++) {
      const key = "0x" + randomBytes(32).toString("hex");
      expect(addressFromPrivateKey(key)).toBe(new Wallet(key).address);
    }
  });
});

describe("createRandomPrivateKey", () => {
  it("returns a usable 32-byte hex key, different every time", () => {
    const a = createRandomPrivateKey();
    const b = createRandomPrivateKey();
    expect(a).toMatch(/^0x[0-9a-f]{64}$/);
    expect(a).not.toBe(b);
    expect(addressFromPrivateKey(a)).toBe(new Wallet(a).address);
  });
});

describe("recoverPersonalSigner", () => {
  it("recovers what ethers verifyMessage recovers", async () => {
    for (let i = 0; i < 25; i++) {
      const wallet = Wallet.createRandom();
      for (const message of messages()) {
        const sig = await wallet.signMessage(message);
        expect(recoverPersonalSigner(message, sig)).toBe(verifyMessage(message, sig));
        expect(recoverPersonalSigner(message, sig)).toBe(wallet.address);
      }
    }
  });

  it("accepts every signature encoding ethers accepts, with the same result", async () => {
    const wallet = Wallet.createRandom();
    const message = randomBytes(32);
    const sig = Signature.from(await wallet.signMessage(message));
    const r = sig.r.slice(2);
    const s = sig.s.slice(2);
    const parity = sig.yParity;
    const encodings = [
      sig.serialized,                                              // v = 27/28
      "0x" + r + s + (parity ? "01" : "00"),                       // v = 0/1
      "0x" + r + s + (parity ? "26" : "25"),                       // EIP-155, chain id 1
      sig.compactSerialized,                                       // EIP-2098, 64 bytes
      (sig.serialized as string).toUpperCase().replace("0X", "0x"), // hex case
    ];
    for (const encoded of encodings) {
      expect(recoverPersonalSigner(message, encoded)).toBe(verifyMessage(message, encoded));
    }
  });

  it("rejects every signature ethers rejects", async () => {
    const wallet = Wallet.createRandom();
    const message = randomBytes(32);
    const sig = Signature.from(await wallet.signMessage(message));
    const r = sig.r.slice(2);
    const s = BigInt(sig.s);
    const v = sig.yParity ? "1c" : "1b";
    const flippedV = sig.yParity ? "1b" : "1c";
    const bad = [
      "0x" + r + hex(N - s) + flippedV,          // high s (malleated twin): top bit set
      "0x" + r + hex(s) + "05",                  // invalid v
      "0x" + r + hex(s),                          // wrong length (r||s without v is 64 bytes: compact) — see below
      "0x" + r + hex(s) + v + "00",              // 66 bytes
      "0x" + "00".repeat(32) + hex(s) + v,       // r = 0
      "0x" + hex(N) + hex(s) + v,                // r = n
      "0xnothex",
      "",
    ];
    for (const encoded of bad) {
      let ethersResult: string | Error;
      try { ethersResult = verifyMessage(message, encoded); } catch (e) { ethersResult = e as Error; }
      let ours: string | Error;
      try { ours = recoverPersonalSigner(message, encoded); } catch (e) { ours = e as Error; }
      if (ethersResult instanceof Error) {
        expect(ours, `should reject ${encoded}`).toBeInstanceOf(Error);
      } else {
        // 64-byte inputs are valid EIP-2098 compact signatures to ethers;
        // they must recover the same (wrong) address, never the signer's.
        expect(ours).toBe(ethersResult);
      }
    }
  });

  it("recovers a different address when the message changes", async () => {
    const wallet = Wallet.createRandom();
    const sig = await wallet.signMessage(new Uint8Array(32).fill(1));
    expect(recoverPersonalSigner(new Uint8Array(32).fill(2), sig)).not.toBe(wallet.address);
  });
});
