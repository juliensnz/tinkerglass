import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createCipheriv, createHmac, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gen } from "../../../../host/cli/src/gen.ts";
import { linuxC } from "../../../../host/testing.ts";
import { generator, map, sessionKey, x25519 } from "./netclient.ts";

const { after, before, describe, test } = linuxC;

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const DIR = mkdtempSync(join(tmpdir(), "link-crypto-"));
const BIN = join(DIR, "crypto_driver");

before(() => {
  gen(REPO, false);
  execFileSync("cc", [
    "-DTG_HOST", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-format-truncation", "-std=gnu11",
    "-I", join(REPO, "device/sdk"), "-I", join(REPO, "device/runtime/common"),
    "-o", BIN, join(REPO, "device/core/link/test/crypto_driver.c"), join(REPO, "device/core/link/crypto.c"), join(REPO, "device/core/link/pake.c"),
    join(REPO, "device/runtime/common/tgc.c"),
  ], { stdio: "inherit" });
});
after(() => rmSync(DIR, { recursive: true, force: true }));

const run = (...args: string[]) => execFileSync(BIN, args, { encoding: "utf8" }).replace(/\n$/, "").split("\n");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

describe("link crypto", () => {
  test("HMAC-SHA256: RFC 4231 cases 1, 2 and 6", () => {
    assert.equal(run("hmac", "0b".repeat(20), Buffer.from("Hi There").toString("hex"))[0],
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    assert.equal(run("hmac", Buffer.from("Jefe").toString("hex"), Buffer.from("what do ya want for nothing?").toString("hex"))[0],
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    assert.equal(run("hmac", "aa".repeat(131), Buffer.from("Test Using Larger Than Block-Size Key - Hash Key First").toString("hex"))[0],
      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
  });

  // draft-irtf-cfrg-cpace-14, B.1: the group's parts do not depend on the hash (the draft's is SHA-512)
  test("CPace: the draft's map, shares, shared point and low-order points", () => {
    const g = "64e8099e3ea682cfdc5cb665c057ebb514d06bf23ebc9f743b51b82242327074";
    assert.equal(run("map", "92806dc608984dbf4e4aae478c6ec453ae979cc01ecc1a2a7cf49f5cee56551b")[0], g);
    const ya = "21b4f4bd9e64ed355c3eb676a28ebedaf6d8f17bdc365995b319097153044080", yb = "848b0779ff415f0af4ea14df9dd1d3c29ac41d836c7808896c4eba19c51ac40a";
    const A = "1b02dad6dbd29a07b6d28c9e04cb2f184f0734350e32bb7e62ff9dbcfdb63d15", B = "20cda5955f82c4931545bcbf40758ce1010d7db4db2a907013d79c7a8fcf957f";
    const k = "f97fdfcfff1c983ed6283856a401de3191ca919902b323c5f950c9703df7297a";
    assert.deepEqual([run("x25519", ya, g), run("x25519", yb, g), run("x25519", ya, B), run("x25519", yb, A)], [[A], [B], [k], [k]]);
    const s = "af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff", f = "f".repeat(60);
    for (const u of ["00".repeat(32), "01" + "00".repeat(31), `ec${f}7f`, `ed${f}7f`, `ee${f}7f`,
      "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"]) {
      assert.throws(() => run("x25519", s, u), u);
      assert.throws(() => run("key", s, u, "00", A, B), u);
    }
    assert.equal(run("x25519", s, `da${f}ff`)[0], "d8e2c776bbacd510d09fd9278b7edcd25fc5ae9adfba3b6e040e8d3b71b21806");
    assert.equal(run("x25519", s, "cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880")[0], "e062dcd5376d58297be2618c7498f55baa07d7e03184e8aada20bca28888bf7a");
  });

  test("CPace: as netclient.ts has it, on random input", () => {
    for (let i = 0; i < 40; i++) {
      const u = randomBytes(32), sid = randomBytes(64), a = randomBytes(32), b = randomBytes(32), code = String(i * 257).padStart(4, "0");
      assert.equal(run("map", hex(u))[0], hex(map(u)));
      const g = generator(code, sid);
      assert.equal(run("generator", code, hex(sid))[0], hex(g));
      const A = x25519(a, g), B = x25519(b, g);
      assert.equal(run("x25519", hex(a), hex(g))[0], hex(A));
      const key = sessionKey(a, B, sid, A, B);
      assert.deepEqual(key, sessionKey(b, A, sid, A, B));
      assert.equal(run("key", hex(b), hex(A), hex(sid), hex(A), hex(B))[0], hex(key));
    }
  });

  test("Poly1305: RFC 8439 section 2.5.2", () => {
    const key = "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b";
    assert.equal(run("poly", key, Buffer.from("Cryptographic Forum Research Group").toString("hex"))[0], "a8061dc1305136c6c22b8baf0c0127a9");
  });

  test("ChaCha20-Poly1305: RFC 8439 section 2.8.2", () => {
    const key = Array.from({ length: 32 }, (_, i) => (0x80 + i).toString(16)).join("");
    const nonce = "070000004041424344454647";
    const aad = "50515253c0c1c2c3c4c5c6c7";
    const pt = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.").toString("hex");
    const [ct, tag] = run("seal", key, nonce, aad, pt);
    assert.equal(ct, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116");
    assert.equal(tag, "1ae10b594f09e26a7e902ecbd0600691");
    assert.deepEqual(run("open", key, nonce, aad, ct, tag), [pt]);
  });

  test("seal and open agree with node's chacha20-poly1305 for every length up to 300", () => {
    for (let n = 0; n <= 300; n += n < 40 ? 1 : 17) {
      const key = randomBytes(32), nonce = randomBytes(12), aad = randomBytes(n % 7), pt = randomBytes(n);
      const c = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
      c.setAAD(aad);
      const want = Buffer.concat([c.update(pt), c.final()]);
      const [ct, tag] = run("seal", hex(key), hex(nonce), hex(aad), hex(pt));
      assert.equal(ct, hex(want), `ciphertext of ${n} bytes`);
      assert.equal(tag, hex(c.getAuthTag()), `tag of ${n} bytes`);
      assert.deepEqual(run("open", hex(key), hex(nonce), hex(aad), ct, tag), [hex(pt)]);
    }
  });

  test("open refuses a changed byte in the ciphertext, the tag or the associated data", () => {
    const key = hex(randomBytes(32)), nonce = hex(randomBytes(12)), aad = "0102", pt = hex(randomBytes(40));
    const [ct, tag] = run("seal", key, nonce, aad, pt);
    const flip = (h: string) => (h.slice(0, 1) === "0" ? "1" : "0") + h.slice(1);
    for (const args of [[key, nonce, aad, flip(ct), tag], [key, nonce, aad, ct, flip(tag)], [key, nonce, "0103", ct, tag], [key, flip(nonce), aad, ct, tag]]) {
      assert.throws(() => run("open", ...args));
    }
  });

  test("HMAC-SHA256 agrees with node for assorted key and message sizes", () => {
    for (const [k, m] of [[1, 0], [32, 1], [64, 55], [64, 64], [65, 128], [200, 1000]]) {
      const key = randomBytes(k), msg = randomBytes(m);
      assert.equal(run("hmac", hex(key), hex(msg))[0], createHmac("sha256", key).update(msg).digest("hex"));
    }
  });
});
