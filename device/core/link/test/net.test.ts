// Host tests for core.link on the network (net.c): the host build against a phone on Node's TLS
// (phone.ts) on the loopback, with the Network mod's state file naming a live holder and the test
// playing core.settings (it opens the pairing window and answers, as the wearer would).
// Run: pnpm test (or tsx --test device/core/link/test/net.test.ts); Linux and a C compiler.
import { createSocket } from "node:dgram";
import { device } from "../../../../host/core/src/contract.ts";
import { T, TOP, a, decode, encode, srv, txt, wire, type Packet } from "./dns.ts";
import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { connect as tcp, type AddressInfo } from "node:net";
import { connect, createServer, type TLSSocket } from "node:tls";
import { fileURLToPath } from "node:url";
import { linuxCxx } from "../../../../host/testing.ts";
import { buildHostLink, fakeMem, hostLws, MEM_B } from "../../../runtime/tgd/test/hostbuild.ts";
import { ControlLink, Role } from "../../../../host/core/src/link.ts";
import { killAll, tmpDir } from "../../../../host/leftovers.ts";
import { identity, Phone, type Identity } from "./phone.ts";

const { after, before, describe, test } = linuxCxx();

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const BIN = tmpDir("link-net-bin-");
const LINK = join(BIN, "tinkerglass_link"), CERT = join(BIN, "netcert"), HOLDER = join(BIN, "network");
const procs: ChildProcess[] = [];
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until(f: () => boolean, ms = 5000, what = "condition") {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (f()) return; await sleep(20); }
  throw new Error(`timed out waiting for ${what}`);
}
let nextPort = 20000 + Math.floor(Math.random() * 20000);

before(() => {
  buildHostLink(REPO, LINK);
  const lws = hostLws(REPO), link = join(REPO, "device/core/link");
  execFileSync("cc", ["-DTG_HOST", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-format-truncation", "-std=gnu11", "-I", join(REPO, "device/sdk"),
    "-I", join(REPO, "device/runtime/common"), "-I", link,
    ...lws.include.flatMap((d) => ["-isystem", d]), "-o", CERT, join(link, "test/netcert_driver.c"), join(link, "netcert.c"), join(REPO, "device/runtime/common/tgc.c"), ...lws.archives, "-lstdc++", "-lpthread"],
  { stdio: "inherit" });
  // the Network mod's holder: a process named "network" (its state file names its pid and start time)
  writeFileSync(`${HOLDER}.c`, "#include <unistd.h>\nint main(void) { sleep(120); return 0; }\n");
  execFileSync("cc", ["-O1", "-o", HOLDER, `${HOLDER}.c`]);
});
after(async () => {
  await killAll(procs);
  rmSync(BIN, { recursive: true, force: true });
});

/** A fresh identity from netcert.c, for a phone */
function newPhone(): Identity {
  const dir = tmpDir("phone-");
  mkdirSync(join(dir, "data/tinkerglass/data/link"), { recursive: true });
  execFileSync(CERT, { env: { ...process.env, TG_ROOT: dir } });
  const d = join(dir, "data/tinkerglass/data/link");
  const id = identity(readFileSync(join(d, "cert")), readFileSync(join(d, "key")));
  rmSync(dir, { recursive: true, force: true });
  return id;
}

interface Goggles { dir: string; run: string; data: string; port: number; link: ChildProcess }

const SETTINGS = ["tinkerglass-settings\t1", "mod\tdemo\tDemo", "bool\tdemo\tfast\t0\tFast"];

async function goggles(opts: { up?: boolean } = {}): Promise<Goggles> {
  const dir = realpathSync(tmpDir("link-net-"));
  const version = join(dir, "vendor/tinkerglass/v1-test"), run = join(dir, "data/tinkerglass/run"), data = join(dir, "data/tinkerglass/data");
  for (const d of [join(run, "link"), join(run, "network"), join(run, "menu"), join(data, "link"), join(dir, "data/tinkerglass/log"),
    join(dir, "data/tinkerglass/config"), join(dir, "data/tinkerglass/state"), version]) mkdirSync(d, { recursive: true });
  fakeMem(dir, { [MEM_B]: 0x01000000 });
  writeFileSync(join(version, "menu"), "");
  writeFileSync(join(version, "settings"), SETTINGS.join("\n") + "\n");
  symlinkSync("v1-test", join(dir, "vendor/tinkerglass/current"));
  writeFileSync(join(run, "session"), "mode=boot tgd=1 ui=2 started=3 healthy=1 dir=v1-test\n");
  const g = { dir, run, data, port: nextPort++ } as Goggles;
  if (opts.up !== false) await linkUp(g);
  g.link = spawn(LINK, [version], { env: { ...process.env, TG_ROOT: dir, TG_TEST_NET_PORT: String(g.port) }, stdio: "ignore" });
  procs.push(g.link);
  // it closes an earlier session's pairing window as it starts, before it makes its certificate
  await until(() => existsSync(join(data, "link/cert")), 5000, "core.link's start");
  return g;
}

async function linkUp(g: Goggles): Promise<void> {
  const h = spawn(HOLDER, { stdio: "ignore" });
  procs.push(h);
  await until(() => existsSync(`/proc/${h.pid}/stat`), 2000, "the holder");
  const start = readFileSync(`/proc/${h.pid}/stat`, "utf8").replace(/^.*\) /, "").split(" ")[19];
  writeFileSync(join(g.run, "network/network.state"),
    `state=up\nlink=wifi\nmode=hotspot\npid=${h.pid}\nstart=${start}\ninterface=lo\naddress=127.0.0.1\nssid=tinkerglass\n`);
}

const linkDown = (g: Goggles) => unlinkSync(join(g.run, "network/network.state"));
const listening = (g: Goggles) => readFileSync("/proc/net/tcp", "utf8").includes(`:${g.port.toString(16).toUpperCase().padStart(4, "0")} 00000000:0000 0A`);
const bootMs = () => Math.floor(Number(readFileSync("/proc/uptime", "utf8").split(" ")[0]) * 1000);
/** core.settings' part: the window, as its pairing page opens it */
const openWindow = (g: Goggles) => writeFileSync(join(g.run, "link/pair"), `${bootMs() + 60000}\n`);
const asked = (g: Goggles) => { try { return readFileSync(join(g.run, "link/pair_ask"), "utf8"); } catch { return ""; } };
const answer = (g: Goggles, digits: string, yes: boolean) => writeFileSync(join(g.run, "link/pair_answer"), `${yes ? "yes" : "no"} ${digits}\n`);
const phones = (g: Goggles) => { try { return readFileSync(join(g.data, "link/phones"), "utf8"); } catch { return ""; } };

/** Pairs `id` as `name`, the wearer saying yes when the goggles ask with the phone's digits. */
async function pairPhone(g: Goggles, id: Identity, name = "Test phone"): Promise<void> {
  openWindow(g);
  await until(() => listening(g), 5000, "the listener");
  const p = await Phone.open(g.port, id, "/pair");
  assert.equal(p.status, 101);
  const r = await p.pair(id, name, (digits) => {
    void until(() => asked(g) === `${digits}\t${name}\n`, 5000, "the question").then(() => answer(g, digits, true));
  });
  assert.equal(r.paired, true);
  p.close();
}

describe("core.link on the network", { timeout: 120000 }, () => {
  test("Bonjour publishes the active TLS endpoint and withdraws it on forget or link loss", async () => {
    const g = await goggles(), host = "127.0.0.1", { group, port } = device.mdns;
    const sock = createSocket({ type: "udp4", reuseAddr: true });
    const got: Packet[] = [];
    sock.on("message", (b, from) => {
      if (from.address === host && from.port === port && (b.readUInt16BE(2) & 0x8000)) got.push(decode(b));
    });
    try {
      await new Promise<void>((ok, fail) => { sock.once("error", fail); sock.bind(port, ok); });
      sock.addMembership(group, host);
      sock.setMulticastInterface(host);
      openWindow(g);
      const announcements = () => got.filter(p => p.answers.length === 4 && p.answers[0].ttl > 0);
      const goodbye = () => got.some(p => p.answers.length === 4 && p.answers.every(r => !r.ttl));
      await until(() => announcements().length === 2, 7000, "two announcements");
      const id = readFileSync(join(g.dir, "data/tinkerglass/state/link.id"), "utf8").trim();
      assert.match(id, /^[0-9a-f]{16}$/);
      const service = ["_tinkerglass", "_tcp", "local"], instance = ["tinkerglass " + id.slice(0, 4), ...service];
      const name = ["tinkerglass-" + id.slice(0, 4), "local"];
      const records = [
        { name: service, type: T.PTR, cls: 1, ttl: 4500, data: wire(instance) },
        { name: instance, type: T.SRV, cls: 1 | TOP, ttl: 120, data: srv(g.port, name) },
        { name: instance, type: T.TXT, cls: 1 | TOP, ttl: 4500, data: txt("txtvers=1", "id=" + id) },
        { name, type: T.A, cls: 1 | TOP, ttl: 120, data: a(host) },
      ];
      assert.deepEqual(announcements()[0].answers, records);
      got.length = 0;
      sock.send(encode({ questions: [{ name: service, type: T.PTR }] }), port, group);
      await until(() => got.length > 0, 5000, "browse reply");
      assert.deepEqual([...got[0].answers, ...got[0].additional], records);
      await pairPhone(g, newPhone());
      assert.equal(goodbye(), false);
      unlinkSync(join(g.data, "link/phones"));
      await until(goodbye, 5000, "withdrawal after forgetting phones");
      got.length = 0;
      openWindow(g);
      await until(() => announcements().length > 0, 5000, "reopening");
      assert.deepEqual(announcements()[0].answers, records);
      linkDown(g);
      await until(goodbye, 5000, "withdrawal on link loss");
    } finally {
      sock.close();
      g.link.kill();
    }
  });

  test("listens only while the Network link is up and a phone has a use for it", async () => {
    const g = await goggles({ up: false });
    await sleep(1200);
    assert.equal(listening(g), false, "no link");
    await linkUp(g);
    await sleep(1200);
    assert.equal(listening(g), false, "no phone paired and no window open");
    openWindow(g);
    await until(() => listening(g), 3000, "the listener");
    unlinkSync(join(g.run, "link/pair"));
    await until(() => !listening(g), 3000, "the listener to close");
    assert.ok(existsSync(join(g.data, "link/cert")) && existsSync(join(g.data, "link/key")), "its certificate");
  });

  test("pairs a phone the wearer says yes to, and serves it the control link", async () => {
    const g = await goggles(), id = newPhone();
    await pairPhone(g, id, "Julien's iPhone");
    assert.equal(phones(g), `${id.hash} Julien's iPhone\n`);
    assert.equal(existsSync(join(g.run, "link/pair")), false, "the window closes once a phone paired");
    const p = await Phone.open(g.port, id, "/link");
    assert.equal(p.status, 101);
    const link = new ControlLink(p.pipe());
    const w = await link.hello(Role.CLI, "net test");
    assert.ok(w.protocol > 0);
    const st = await link.status();
    assert.ok(st);
    const cfg = await link.getConfig("demo");
    assert.equal(cfg.mods[0].values.find((v) => v.key === "fast")?.value, "0");
    await link.close();
  });

  test("the digits match only within one session, and a no is a no", async () => {
    const g = await goggles(), id = newPhone();
    openWindow(g);
    await until(() => listening(g), 5000, "the listener");
    const seen: string[] = [];
    const p = await Phone.open(g.port, id, "/pair");
    const r = await p.pair(id, "Other phone", (digits) => {
      seen.push(digits);
      void until(() => asked(g).startsWith(`${digits}\t`), 5000, "the question").then(() => answer(g, digits, false));
    });
    assert.equal(r.paired, false);
    assert.equal(phones(g), "");
    p.close();
    const p2 = await Phone.open(g.port, id, "/pair");
    const r2 = await p2.pair(id, "Other phone", (digits) => {
      seen.push(digits);
      void until(() => asked(g).startsWith(`${digits}\t`), 5000, "the question").then(async () => {
        answer(g, digits === "000000" ? "000001" : "000000", true);
        await sleep(500);
        unlinkSync(join(g.run, "link/pair"));   // the wearer leaves the page: the window closes
      });
    });
    assert.equal(r2.paired, false, "an answer for other digits is no answer");
    assert.equal(asked(g), "", "the question is gone with the window");
    p2.close();
    assert.equal(seen.length, 2);
  });

  test("someone in between makes the two sides show different digits", async () => {
    const g = await goggles(), id = newPhone(), fake = newPhone();
    openWindow(g);
    await until(() => listening(g), 5000, "the listener");
    // takes the phone's connection with its own certificate, and passes everything on in a session of its own
    const between = createServer({ cert: fake.cert, key: fake.key, requestCert: true, rejectUnauthorized: false }, (phone: TLSSocket) => {
      const real = connect({ host: "127.0.0.1", port: g.port, cert: fake.cert, key: fake.key, rejectUnauthorized: false });
      phone.pipe(real).pipe(phone);
      for (const s of [phone, real]) s.on("error", () => { phone.destroy(); real.destroy(); });
    });
    await new Promise<void>((ok) => between.listen(0, "127.0.0.1", ok));
    try {
      const p = await Phone.open((between.address() as AddressInfo).port, id, "/pair");
      let shown = "", there = "";
      const r = await p.pair(id, "Test phone", (digits) => {
        shown = digits;
        void until(() => asked(g) !== "", 5000, "the question").then(() => { there = asked(g).split("\t")[0]; answer(g, there, false); });
      });
      assert.match(there, /^\d{6}$/);
      assert.notEqual(shown, there);
      assert.equal(r.paired, false);
      p.close();
    } finally { between.close(); }
  });

  test("TLS 1.2 and 1.3 on P-256, and nothing else", async () => {
    const g = await goggles(), id = newPhone();
    for (const version of ["TLSv1.2", "TLSv1.3"] as const) {
      openWindow(g);
      await until(() => listening(g), 5000, "the listener");
      const p = await Phone.open(g.port, id, "/pair", "", { minVersion: version, maxVersion: version });
      const r = await p.pair(id, version, (digits) => { void until(() => asked(g) === `${digits}\t${version}\n`, 5000, "the same digits").then(() => answer(g, digits, true)); });
      assert.equal(r.paired, true, version);
      assert.equal(p.sock.getProtocol(), version);
      p.close();
      const l = await Phone.open(g.port, id, "/link", "", { minVersion: version, maxVersion: version });
      await new ControlLink(l.pipe()).hello(Role.CLI, "net test");
      l.close();
    }
    await assert.rejects(Phone.open(g.port, id, "/link", "", { ecdhCurve: "X25519" }));
    const plain = await new Promise<string>((ok) => {
      const s = tcp(g.port, "127.0.0.1", () => s.write("GET /link HTTP/1.1\r\nHost: goggles\r\n\r\n"));
      let got = "";
      s.on("data", (d) => { got += d.toString("latin1"); });
      s.on("error", () => {});
      s.on("close", () => ok(got));
    });
    assert.doesNotMatch(plain, /HTTP/, "nothing without TLS");
    // no certificate: an HTTP answer of any kind would resolve (TLS 1.3 refuses only when the phone reads)
    for (const version of ["TLSv1.2", "TLSv1.3"] as const)
      await assert.rejects(Phone.open(g.port, id, "/link", "", { cert: undefined, key: undefined, minVersion: version, maxVersion: version }), version);
  });

  test("large messages both ways, and only so many phones at once", async () => {
    const g = await goggles(), id = newPhone();
    await pairPhone(g, id);
    const file = join(g.dir, "data/tinkerglass/big"), bytes = Buffer.alloc(200_000, "0123456789abcdef");
    writeFileSync(file, bytes);
    const open = async () => {
      const p = await Phone.open(g.port, id, "/link");
      assert.equal(p.status, 101);
      const link = new ControlLink(p.pipe());
      await link.hello(Role.CLI, "net test");
      return { p, link };
    };
    const both = [await open(), await open()];
    assert.equal((await Phone.open(g.port, id, "/link")).status, 503, "a third phone");
    await Promise.all(both.map(async ({ link }, n) => {
      const got = await link.readWhole("/data/tinkerglass/big");
      assert.ok(got && Buffer.from(got).equals(bytes), "read whole");
      await link.writeFile(`/data/tinkerglass/copy${n}`, bytes);
      assert.ok(readFileSync(`${file.slice(0, -3)}copy${n}`).equals(bytes), "written whole");
    }));
    both[0].p.close();
    await sleep(500);
    const again = await open();
    again.p.close();
    both[1].p.close();
  });

  test("turns away strangers, web pages, a closed window and bad frames", async () => {
    const g = await goggles(), id = newPhone(), stranger = newPhone();
    await pairPhone(g, id);
    assert.equal((await Phone.open(g.port, stranger, "/link")).status, 403, "an unpaired phone");
    assert.equal((await Phone.open(g.port, id, "/pair")).status, 403, "no window");
    assert.equal((await Phone.open(g.port, id, "/link", "Origin: https://example.com\r\n")).status, 403, "a web page");
    assert.equal((await Phone.open(g.port, id, "/other")).status, 404);
    const p = await Phone.open(g.port, id, "/link");
    p.sendFrame(2, Buffer.from("not a frame of the link"));
    await until(() => p.ended !== null, 3000, "the end of a connection that sent no frame");
    const q = await Phone.open(g.port, id, "/link");
    q.sendFrame(2, Buffer.from([0x54, 1, 0, 0, 0, 0, 0, 0]), true, false);
    await until(() => q.ended !== null, 3000, "the end of a connection that did not mask");
  });

  test("a forgotten phone and a link that goes end the connection", async () => {
    const g = await goggles(), id = newPhone();
    await pairPhone(g, id);
    const p = await Phone.open(g.port, id, "/link");
    const link = new ControlLink(p.pipe());
    await link.hello(Role.CLI, "net test");
    unlinkSync(join(g.data, "link/phones"));
    await until(() => p.ended !== null, 4000, "the end after Forget");
    await until(() => !listening(g), 3000, "the listener to close: nobody is paired");
    writeFileSync(join(g.data, "link/phones"), `${id.hash} Test phone\n`);
    await until(() => listening(g), 3000, "the listener");
    const q = await Phone.open(g.port, id, "/link");
    await new ControlLink(q.pipe()).hello(Role.CLI, "net test");
    linkDown(g);
    await until(() => q.ended !== null, 4000, "the end after the link went");
  });

  test("a message in fragments, with a ping inside, gets through", async () => {
    const g = await goggles(), id = newPhone();
    await pairPhone(g, id);
    const p = await Phone.open(g.port, id, "/link");
    const link = new ControlLink(p.pipe());
    // a Hello in three fragments, a ping between them
    const frames: Buffer[] = [];
    const orig = p.sendFrame.bind(p);
    p.sendFrame = (op, payload, fin = true, masked = true) => {
      if (op !== 2 || payload.length < 9) { orig(op, payload, fin, masked); return; }
      const a = payload.subarray(0, 3), b = payload.subarray(3, 7), c = payload.subarray(7);
      orig(2, a, false); orig(9, Buffer.from("hi")); orig(0, b, false); orig(0, c, true);
      frames.push(Buffer.from(payload));
    };
    await link.hello(Role.CLI, "net test");
    assert.ok(frames.length >= 1);
    p.sendFrame = orig;
    const cfg = await link.getConfig("demo");
    assert.equal(cfg.mods[0].mod, "demo");
  });
});
