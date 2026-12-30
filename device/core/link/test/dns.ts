// DNS packets for the Bonjour tests: enough of RFC 1035 to ask, to answer falsely, and to read replies.
export const T = { A: 1, PTR: 12, TXT: 16, SRV: 33, ANY: 255 } as const;
/** In a question: answer to me alone. In a record: the only one of its name and type. */
export const TOP = 0x8000;

export interface Question { name: string[]; type: number; cls?: number }
export interface Rr { name: string[]; type: number; cls?: number; ttl: number; data: Buffer }
export interface Packet { id: number; flags: number; questions: Question[]; answers: Rr[]; authority: Rr[]; additional: Rr[] }

const u16 = (n: number) => [n >> 8 & 255, n & 255];
export const wire = (name: string[]) => Buffer.concat([...name.map((l) => { const b = Buffer.from(l); return Buffer.from([b.length, ...b]); }), Buffer.from([0])]);
export const srv = (port: number, host: string[]) => Buffer.concat([Buffer.from([0, 0, 0, 0, ...u16(port)]), wire(host)]);
export const txt = (...s: string[]) => Buffer.concat(s.map((x) => Buffer.from([x.length, ...Buffer.from(x)])));
export const a = (ip: string) => Buffer.from(ip.split(".").map(Number));

export function encode(p: Partial<Packet>): Buffer {
  const { id = 0, flags = 0, questions = [], answers = [], authority = [], additional = [] } = p;
  return Buffer.concat([
    Buffer.from([id, flags, questions.length, answers.length, authority.length, additional.length].flatMap(u16)),
    ...questions.map((q) => Buffer.concat([wire(q.name), Buffer.from([...u16(q.type), ...u16(q.cls ?? 1)])])),
    ...[...answers, ...authority, ...additional].map((r) =>
      Buffer.concat([wire(r.name), Buffer.from([...u16(r.type), ...u16(r.cls ?? 1), ...u16(r.ttl >>> 16), ...u16(r.ttl), ...u16(r.data.length)]), r.data])),
  ]);
}

export function decode(b: Buffer): Packet {
  let at = 12;
  const name = (): string[] => {
    const out: string[] = [];
    for (let n = b[at++]; n; n = b[at++]) { out.push(b.toString("utf8", at, at + n)); at += n; }   // ours has no pointers
    return out;
  };
  const n16 = () => b.readUInt16BE((at += 2) - 2);
  const rr = (): Rr => {
    const r: Rr = { name: name(), type: n16(), cls: n16(), ttl: n16() * 65536 + n16(), data: Buffer.alloc(0) }, n = n16();
    r.data = b.subarray(at, at += n);
    return r;
  };
  const many = <X>(n: number, f: () => X) => Array.from({ length: n }, f);
  const [id, flags, q, an, ns, ar] = many(6, () => b.readUInt16BE(0)).map((_, i) => b.readUInt16BE(2 * i));
  const p = { id, flags, questions: many(q, () => ({ name: name(), type: n16(), cls: n16() })), answers: many(an, rr), authority: many(ns, rr), additional: many(ar, rr) };
  if (at !== b.length) throw new Error(`${b.length - at} bytes too many`);
  return p;
}
