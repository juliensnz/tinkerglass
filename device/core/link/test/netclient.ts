// A phone for core.link over the network: the handshake and the records of
// contract/tinkerglass-control.proto, as a Pipe for host/core/src/link.ts's ControlLink.
//
// To try it on goggles from a computer on their network (Node 24; nothing is stored on the goggles
// but the pairing, which "Forget all phones" removes):
//   node device/core/link/test/netclient.ts <address> <code the goggles show>     pairs, prints the key
//   node device/core/link/test/netclient.ts <address> <key> [mod key=value]       status, or a setting
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, randomBytes, timingSafeEqual } from "node:crypto";
import { connect, type Socket } from "node:net";
import { ControlLink, Role, settings, type Pipe } from "../../../../host/core/src/link.ts";
import { device } from "../../../../host/core/src/contract.ts";

export const PORT: number = device.limits.link_net_port;
const PAIRING = Buffer.alloc(8);
const hmac = (key: Uint8Array | string, ...parts: (Uint8Array | string)[]) => {
  const h = createHmac("sha256", key);
  for (const p of parts) h.update(p);
  return h.digest();
};

export class Refused extends Error {
  readonly status: number;
  constructor(status: number) { super(`refused with status ${status}`); this.status = status; }
}

// CPace as the .proto has it, written apart from pake.c: BigInt for the map, OpenSSL's X25519.
const P = 2n ** 255n - 19n, J = 486662n;
const mod = (n: bigint) => ((n % P) + P) % P;
const pow = (b: bigint, e: bigint) => { let r = 1n; for (b = mod(b); e; e >>= 1n, b = mod(b * b)) if (e & 1n) r = mod(r * b); return r; };
const number = (b: Uint8Array) => BigInt(`0x${Buffer.from(b).reverse().toString("hex")}`);
const lv = (...parts: (Uint8Array | string)[]) => Buffer.concat(parts.flatMap((p) => [Buffer.from([p.length]), Buffer.from(p)]));
const sha256 = (...parts: Uint8Array[]) => createHash("sha256").update(Buffer.concat(parts)).digest();

/** Elligator 2 for curve25519, the u coordinate. */
export function map(b: Uint8Array): Buffer {
  const u = number(b) & (2n ** 255n - 1n), v = mod(-J * pow(1n + 2n * u * u, P - 2n));
  const x = pow(v ** 3n + J * v * v + v, (P - 1n) / 2n) === 1n ? v : mod(-v - J);
  return Buffer.from(x.toString(16).padStart(64, "0"), "hex").reverse();
}
export const generator = (code: string, sid: Uint8Array) =>
  map(sha256(lv("CPace255", code, Buffer.alloc(53 - code.length), "tinkerglass", sid)));
/** Throws when the result is zero. */
export const x25519 = (scalar: Uint8Array, point: Uint8Array) => diffieHellman({
  privateKey: createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), scalar]), format: "der", type: "pkcs8" }),
  publicKey: createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), point]), format: "der", type: "spki" }),
});
export const sessionKey = (secret: Uint8Array, theirs: Uint8Array, sid: Uint8Array, phone: Uint8Array, goggles: Uint8Array) =>
  sha256(lv("CPace255_ISK", sid, x25519(secret, theirs)), lv(phone, ""), lv(goggles, ""));

/** Reads exact counts of bytes from a socket. */
class Reader {
  private have = Buffer.alloc(0);
  private ended: Error | null = null;
  private wake: (() => void) | null = null;
  constructor(sock: Socket) {
    sock.on("data", (c: Buffer) => { this.have = Buffer.concat([this.have, c]); this.wake?.(); });
    sock.on("close", () => { this.ended ??= new Error("the goggles closed the connection"); this.wake?.(); });
    sock.on("error", (e) => { this.ended ??= e; this.wake?.(); });
  }
  async read(n: number): Promise<Buffer> {
    while (this.have.length < n) {
      if (this.ended) throw this.ended;
      await new Promise<void>((ok) => { this.wake = ok; });
    }
    const out = this.have.subarray(0, n);
    this.have = this.have.subarray(n);
    return out;
  }
}

export interface Secure extends Pipe { sock: Socket; seal(data: Uint8Array): Buffer }

/** Connects and proves the key for `id`; to pair, `id` is 8 zero bytes and `secret` the code. */
export async function secure(address: string, id: Uint8Array, secret: Uint8Array | string, port = PORT,
                             beforeProof?: () => Promise<void>): Promise<Secure> {
  const sock = connect(port, address);
  const reader = new Reader(sock);
  await new Promise<void>((ok, fail) => { sock.once("connect", ok); sock.once("error", fail); });
  const nc = randomBytes(32);
  sock.write(Buffer.concat([Buffer.from("TGL1"), id, nc]));
  const status = (await reader.read(1))[0];
  if (status) { sock.destroy(); throw new Refused(status); }
  const ns = await reader.read(32);
  let key: Uint8Array, proof: Buffer;
  if (typeof secret === "string") {
    const sid = Buffer.concat([nc, ns]), theirs = await reader.read(32), own = randomBytes(32);
    const share = x25519(own, generator(secret, sid));
    key = sessionKey(own, theirs, sid, share, theirs);
    sock.write(Buffer.concat([share, hmac(key, "tgl1-client", id, nc, ns)]));
    proof = await reader.read(32).catch(() => { throw new Error("wrong code"); });
  } else {
    key = secret;
    proof = await reader.read(32);
  }
  if (!timingSafeEqual(proof, hmac(key, "tgl1-server", id, nc, ns))) { sock.destroy(); throw new Error("these goggles do not know the key"); }
  if (beforeProof) await beforeProof();
  if (typeof secret !== "string") sock.write(hmac(key, "tgl1-client", id, nc, ns));
  const tx = hmac(key, "tgl1-c2s", id, nc, ns), rx = hmac(key, "tgl1-s2c", id, nc, ns);
  let sent = 0n, got = 0n;
  const nonce = (n: bigint) => { const b = Buffer.alloc(12); b.writeBigUInt64LE(n, 4); return b; };
  const seal = (data: Uint8Array) => {
    const len = Buffer.alloc(4);
    len.writeUInt32LE(data.length);
    const c = createCipheriv("chacha20-poly1305", tx, nonce(sent++), { authTagLength: 16 });
    c.setAAD(len, { plaintextLength: data.length });
    return Buffer.concat([len, c.update(data), c.final(), c.getAuthTag()]);
  };
  return {
    sock, seal,
    send: (data) => new Promise((ok, fail) => { sock.write(seal(data), (e) => (e ? fail(e) : ok())); }),
    async recv() {
      const len = Buffer.from(await reader.read(4)), n = len.readUInt32LE();
      const body = await reader.read(n + 16);
      const d = createDecipheriv("chacha20-poly1305", rx, nonce(got++), { authTagLength: 16 });
      d.setAAD(len, { plaintextLength: n });
      d.setAuthTag(body.subarray(n));
      return new Uint8Array(Buffer.concat([d.update(body.subarray(0, n)), d.final()]));
    },
    async close() { sock.destroy(); },
  };
}

export interface Phone { id: Uint8Array; key: Uint8Array }

/** Pairs with the code the goggles show. */
export async function pair(address: string, code: string, name: string | Uint8Array, port = PORT): Promise<Phone> {
  const s = await secure(address, PAIRING, code, port);
  try {
    await s.send(typeof name === "string" ? new TextEncoder().encode(name) : name);
    const r = await s.recv();
    return { id: r.slice(0, 8), key: r.slice(8, 40) };
  } finally { await s.close(); }
}

if (import.meta.main) {
  const [address, secret, mod, ...set] = process.argv.slice(2);
  if (!address || !secret) throw new Error("usage: netclient.ts <address> <code or key> [mod key=value ...]");
  if (secret.length < 80) {
    const p = await pair(address, secret, "netclient");
    console.log(`paired; the key: ${Buffer.concat([p.id, p.key]).toString("hex")}`);
  } else {
    const b = Buffer.from(secret, "hex");
    const l = new ControlLink(await secure(address, b.subarray(0, 8), b.subarray(8)));
    await l.hello(Role.PHONE_APP, "netclient", 5000);
    if (set.length) {
      const r = await l.setConfig(mod, Object.fromEntries(set.map((s) => s.split(/=(.*)/s).slice(0, 2))), true);
      console.log({ ...r, values: settings(r.values) });
    } else if (mod) console.log(JSON.parse((await l.getManifest(mod)).manifest), settings((await l.getConfig(mod)).mods[0].values));
    else console.dir(await l.status(), { depth: 6 });
    await l.close();
  }
}
