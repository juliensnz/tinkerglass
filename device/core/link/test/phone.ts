// A phone for the tests of core.link on the network (net.test.ts): TLS 1.2 with its own certificate, a
// WebSocket (RFC 6455) in it, the pairing of net.c, and a Pipe for ControlLink once paired.
import { createHash, createHmac, createPrivateKey, randomBytes, X509Certificate } from "node:crypto";
import { connect, type TLSSocket } from "node:tls";
import type { Pipe } from "../../../../host/core/src/link.ts";

export interface Identity { cert: string; key: string; hash: string }
export const LABEL = "EXPORTER-tinkerglass-pair";

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest();

export class Phone {
  private buf = Buffer.alloc(0);
  private wake: (() => void) | null = null;
  ended: Error | null = null;
  status = 0;

  readonly sock: TLSSocket;

  private constructor(sock: TLSSocket) {
    this.sock = sock;
    sock.on("data", (c: Buffer) => { this.buf = Buffer.concat([this.buf, c]); this.wake?.(); });
    sock.on("close", () => { this.ended ??= new Error("the goggles closed the connection"); this.wake?.(); });
    sock.on("error", (e) => { this.ended ??= e; this.wake?.(); });
  }

  /** TLS, then the upgrade to `path`; resolves with the HTTP status (101 when it is a WebSocket). */
  static async open(port: number, id: Identity, path: string, extra = ""): Promise<Phone> {
    const sock = connect({ host: "127.0.0.1", port, cert: id.cert, key: id.key, rejectUnauthorized: false, maxVersion: "TLSv1.2" });
    await new Promise<void>((ok, fail) => { sock.once("secureConnect", ok); sock.once("error", fail); });
    const p = new Phone(sock);
    const key = randomBytes(16).toString("base64");
    sock.write(`GET ${path} HTTP/1.1\r\nHost: goggles\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\n` +
      `Sec-WebSocket-Version: 13\r\n${extra}\r\n`);
    const head = (await p.until(() => { const i = p.buf.indexOf("\r\n\r\n"); return i < 0 ? null : i + 4; })).toString();
    p.status = Number(/^HTTP\/1\.1 (\d{3}) /.exec(head)?.[1] ?? 0);
    if (p.status === 101) {
      const want = createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
      if (!head.includes(`\r\nSec-WebSocket-Accept: ${want}\r\n`)) throw new Error(`a wrong Sec-WebSocket-Accept: ${head}`);
    }
    return p;
  }

  /** the goggles' certificate, as TLS gave it */
  get goggles(): Buffer { return this.sock.getPeerCertificate(true).raw; }

  private async until(take: () => number | null): Promise<Buffer> {
    for (;;) {
      const n = take();
      if (n !== null) { const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); return out; }
      if (this.ended) throw this.ended;
      await new Promise<void>((ok) => { this.wake = ok; });
    }
  }

  /** one frame, masked as a client's are (unless `masked` is false, to see it refused) */
  sendFrame(opcode: number, payload: Uint8Array, fin = true, masked = true): void {
    const n = payload.length, mask = randomBytes(4);
    const head = n < 126 ? Buffer.from([0, n]) : n < 65536 ? Buffer.from([0, 126, n >> 8, n & 255]) : Buffer.concat([Buffer.from([0, 127]), (() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; })()]);
    head[0] = (fin ? 0x80 : 0) | opcode;
    if (masked) head[1] |= 0x80;
    const body = Buffer.from(payload);
    if (masked) for (let i = 0; i < n; i++) body[i] ^= mask[i % 4];
    this.sock.write(Buffer.concat([head, masked ? mask : Buffer.alloc(0), body]));
  }

  /** the next message from the goggles (unmasked, as a server's are): its opcode and bytes */
  async message(): Promise<{ opcode: number; data: Buffer }> {
    const parts: Buffer[] = [];
    let opcode = 0;
    for (;;) {
      const head = await this.until(() => {
        if (this.buf.length < 2) return null;
        const l = this.buf[1] & 0x7f, h = 2 + (l === 126 ? 2 : l === 127 ? 8 : 0);
        if (this.buf.length < h) return null;
        const n = l === 126 ? this.buf.readUInt16BE(2) : l === 127 ? Number(this.buf.readBigUInt64BE(2)) : l;
        return this.buf.length < h + n ? null : h + n;
      });
      if (head[1] & 0x80) throw new Error("the goggles masked a frame");
      const l = head[1] & 0x7f, h = 2 + (l === 126 ? 2 : l === 127 ? 8 : 0);
      const op = head[0] & 0x0f;
      if (op >= 8) { if (op === 8) throw new Error("the goggles closed the WebSocket"); continue; }
      opcode ||= op;
      parts.push(head.subarray(h));
      if (head[0] & 0x80) return { opcode, data: Buffer.concat(parts) };
    }
  }

  /** net.c's pairing: commitment, values, name; the digits this side shows, then the goggles' verdict */
  async pair(id: Identity, name: string, digitsShown?: (d: string) => void): Promise<{ digits: string; paired: boolean }> {
    const commit = (await this.message()).data;
    const own = randomBytes(32);
    this.sendFrame(2, own);
    const theirs = (await this.message()).data;
    if (!sha256(theirs).equals(commit)) throw new Error("the goggles' value does not match their commitment");
    this.sendFrame(1, Buffer.from(name));
    const secret = this.sock.exportKeyingMaterial(32, LABEL, Buffer.alloc(0));
    const mac = createHmac("sha256", secret).update(sha256(this.goggles)).update(Buffer.from(id.hash, "hex")).update(theirs).update(own).digest();
    const digits = String(mac.readUInt32BE(0) % 1000000).padStart(6, "0");
    digitsShown?.(digits);
    const verdict = (await this.message()).data;
    return { digits, paired: verdict.length === 1 && verdict[0] === 1 };
  }

  /** the control link's frames, one message each */
  pipe(): Pipe {
    let pending = Buffer.alloc(0);
    return {
      send: async (d) => {
        pending = Buffer.concat([pending, d]);
        while (pending.length >= 8) {
          const n = 8 + pending.readUInt32LE(4);
          if (pending.length < n) break;
          this.sendFrame(2, pending.subarray(0, n));
          pending = pending.subarray(n);
        }
      },
      recv: async () => (await this.message()).data,
      close: async () => { this.sock.end(); },
    };
  }

  close(): void { this.sock.destroy(); }
}

/** A P-256 identity in PEM for Node's TLS, from the DER certificate and raw 32-byte key netcert.c writes. */
export function identity(der: Buffer, raw: Buffer): Identity {
  const x = new X509Certificate(der);
  const pub = x.publicKey.export({ format: "jwk" }) as { kty: string; crv: string; x: string; y: string };
  const key = createPrivateKey({ key: { ...pub, d: raw.toString("base64url") }, format: "jwk" }).export({ format: "pem", type: "pkcs8" }).toString();
  return { cert: x.toString(), key, hash: sha256(der).toString("hex") };
}
