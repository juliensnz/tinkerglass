// Whether an iPhone (Network framework) and the goggles' TLS library (BearSSL) can pair by a number from one
// mutually authenticated session, the control link being a WebSocket in it. Needs a Mac with Xcode (docs/dev.md).
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { connect as tlsConnect } from "node:tls";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { after, before, describe, test } from "node:test";
import { ensureBearssl } from "../../../../../host/cli/src/bearssl.ts";

const HERE = import.meta.dirname;
const MAC = process.platform === "darwin" && spawnSync("xcrun", ["--find", "swiftc"], { stdio: "ignore" }).status === 0;
/** TG_SIMULATOR=1: the phone's side in an iOS simulator (any iPhone, booted or not), or =<udid> in that one. */
const SIM = ((want = process.env.TG_SIMULATOR) => {
  if (!want || !MAC) return undefined;
  if (want !== "1") return want;
  const all = JSON.parse(execFileSync("xcrun", ["simctl", "list", "devices", "available", "--json"]).toString()) as { devices: Record<string, { name: string; udid: string }[]> };
  const phone = Object.entries(all.devices).filter(([r]) => r.includes("iOS")).flatMap(([, d]) => d).find((d) => d.name.startsWith("iPhone"));
  if (!phone) throw new Error("TG_SIMULATOR=1: no iPhone simulator; add one in Xcode (Window → Devices and Simulators)");
  return phone.udid;
})();
const TMP = mkdtempSync(join(tmpdir(), "link-tls-"));
const SERVER = join(TMP, "server"), CLIENT = join(TMP, "client");
type Said = Record<string, string>;
interface Identity { der: string; raw: string; p12: string; pem: string; key: string; hash: string }

function identity(name: string): Identity {
  const f = (ext: string) => join(TMP, `${name}.${ext}`);
  const ssl = (...a: string[]) => execFileSync("openssl", a, { stdio: ["ignore", "pipe", "pipe"] });
  ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650", "-subj", `/CN=${name}`, "-keyout", f("key"), "-out", f("pem"));
  ssl("x509", "-in", f("pem"), "-outform", "DER", "-out", f("der"));
  ssl("pkcs12", "-export", "-in", f("pem"), "-inkey", f("key"), "-out", f("p12"), "-passout", "pass:test",
    "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1");
  const text = ssl("pkey", "-in", f("key"), "-noout", "-text").toString();
  const key = /priv:([\s0-9a-f:]+)pub:/.exec(text)![1].replace(/[^0-9a-f]/g, "");
  writeFileSync(f("raw"), Buffer.from(key.slice(-64).padStart(64, "0"), "hex"));
  return { der: f("der"), raw: f("raw"), p12: f("p12"), pem: f("pem"), key: f("key"), hash: createHash("sha256").update(readFileSync(f("der"))).digest("hex") };
}

function program(cmd: string, args: string[], line?: (k: string, v: string) => void): Promise<Said> {
  const p = spawn(cmd, args, { stdio: ["ignore", "pipe", "inherit"] }), said: Said = {};
  createInterface({ input: p.stdout }).on("line", (l) => {
    const [, k, v] = /^(\S+) ?(.*)$/.exec(l) ?? [];
    if (k) { said[k] = v; line?.(k, v); }
  });
  return new Promise((ok, fail) => { p.on("error", fail); p.on("close", () => ok(said)); });
}

async function connect(goggles: Identity, phone: Identity, pin: { goggles?: string; phone?: string } = {}): Promise<{ g: Said; p: Said }> {
  let p!: Promise<Said>;
  const g = await program(SERVER, [goggles.der, goggles.raw, ...(pin.phone ? [pin.phone] : [])], (k, v) => {
    if (k !== "port") return;
    const args = [v, phone.p12, ...(pin.goggles ? [pin.goggles] : [])];
    p = SIM ? program("xcrun", ["simctl", "spawn", "--standalone", SIM, CLIENT, ...args]) : program(CLIENT, args);
  });
  return { g, p: await p };
}

describe("pairing over TLS", { skip: !MAC && "needs a Mac with Xcode", timeout: 180000 }, () => {
  let goggles: Identity, phone: Identity, other: Identity;
  before(async () => {
    const lib = await ensureBearssl(resolve(HERE, "../../../../../out/cache"), { cc: "cc", ar: "ar", args: [] }, () => {});
    execFileSync("cc", ["-O1", "-g", "-fsanitize=address,undefined", "-Wall", "-Wextra", "-Werror", "-std=gnu11", ...lib.include.flatMap((d) => ["-I", d]), "-o", SERVER, join(HERE, "server.c"), lib.archive], { stdio: "inherit" });
    execFileSync("xcrun", ["-sdk", SIM ? "iphonesimulator" : "macosx", "swiftc", "-swift-version", "6", "-target", SIM ? "arm64-apple-ios26.0-simulator" : "arm64-apple-macosx15.0", "-o", CLIENT, join(HERE, "client.swift")], { stdio: "inherit" });
    [goggles, phone, other] = ["goggles", "phone", "other"].map(identity);
  });
  after(() => rmSync(TMP, { recursive: true, force: true }));

  test("both sides get the same number, another one each time", async (t) => {
    const seen = new Set<string>();
    for (let i = 0; i < 5; i++) {
      const { g, p } = await connect(goggles, phone);
      t.diagnostic(`goggles ${g.number ?? g.error}, phone ${p.number ?? p.error}, TLS ${p.version}`);
      assert.match(g.number ?? "", /^\d{6}$/);
      assert.equal(p.number, g.number);
      assert.equal(p.exporter, g.exporter);
      assert.equal(g.peer, phone.hash);
      assert.equal(p.peer, goggles.hash);
      seen.add(g.number);
    }
    assert.ok(seen.size > 1);
  });

  test("someone in between shows two numbers", async () => {
    const toPhone = await connect(other, phone), toGoggles = await connect(goggles, other);
    assert.ok(toPhone.p.number && toGoggles.g.number);
    assert.notEqual(toPhone.p.number, toGoggles.g.number);
  });

  test("a web page is turned away, and so is anything but the link", async () => {
    for (const [req, status] of [[`GET /link HTTP/1.1\r\nHost: x\r\nOrigin: https://example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`, "403"],
      ["GET / HTTP/1.1\r\nHost: x\r\n\r\n", "404"], ["GET /link HTTP/1.1\r\nHost: x\r\n\r\n", "400"]]) {
      let answer = "";
      const g = await program(SERVER, [goggles.der, goggles.raw], (k, v) => {
        if (k !== "port") return;
        const s = tlsConnect({ host: "127.0.0.1", port: Number(v), rejectUnauthorized: false, cert: readFileSync(phone.pem), key: readFileSync(phone.key) }, () => s.write(req));
        s.on("data", (d) => { answer += d; });
        s.on("error", () => {});
      });
      assert.equal(g.refused, status);
      assert.match(answer, new RegExp(`^HTTP/1.1 ${status} `));
    }
  });

  test("after pairing only the pinned certificates connect", async () => {
    const pin = { goggles: goggles.hash, phone: phone.hash };
    const ok = await connect(goggles, phone, pin);
    assert.ok(ok.g.number && ok.p.number);
    const stranger = await connect(goggles, other, pin);
    assert.match(stranger.g.error ?? "", /^handshake 62$/);
    const impostor = await connect(other, phone, pin);
    assert.match(impostor.p.error ?? "", /^connection/);
    assert.equal(impostor.g.number, undefined);
  });
});
