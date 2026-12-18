// A phone for core.link over the network: the handshake and the records of
// contract/tinkerglass-control.proto, as a Pipe for host/core/src/link.ts's ControlLink.
//
// To try it on goggles from a computer on their network (Node 24; nothing is stored on the goggles
// but the pairing, which "Forget all phones" removes):
//   node device/core/link/test/netclient.ts <address> <code the goggles show>     pairs, prints the key
//   node device/core/link/test/netclient.ts <address> <key> [mod key=value]       status, or a setting
import { createCipheriv, createDecipheriv, createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto";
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
export async function secure(address: string, id: Uint8Array, secret: Uint8Array | string, port = PORT): Promise<Secure> {
  const sock = connect(port, address);
  const reader = new Reader(sock);
  await new Promise<void>((ok, fail) => { sock.once("connect", ok); sock.once("error", fail); });
  const nc = randomBytes(32);
  sock.write(Buffer.concat([Buffer.from("TGL1"), id, nc]));
  const status = (await reader.read(1))[0];
  if (status) { sock.destroy(); throw new Refused(status); }
  const ns = await reader.read(32), proof = await reader.read(32);
  const key = typeof secret === "string" ? pbkdf2Sync(secret, Buffer.concat([nc, ns]), device.limits.link_pair_rounds, 32, "sha256") : secret;
  if (!timingSafeEqual(proof, hmac(key, "tgl1-server", id, nc, ns))) { sock.destroy(); throw new Error("these goggles do not know the key"); }
  sock.write(hmac(key, "tgl1-client", id, nc, ns));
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
  const s = await secure(address, PAIRING, code.toUpperCase().replace("-", ""), port);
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
    } else if (mod) console.log(await l.getSchema(mod), settings((await l.getConfig(mod)).mods[0].values));
    else console.dir(await l.status(), { depth: 6 });
    await l.close();
  }
}
