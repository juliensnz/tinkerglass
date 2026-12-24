// Host tests for core.link over the network: the host build with a Network mod's state file that
// names 127.0.0.1, and netclient.ts as the phone (Node's crypto against ours).
import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createSocket, type Socket } from "node:dgram";
import { connect } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { device } from "../../../../host/core/src/contract.ts";
import { ClientMessage, Code, ControlLink, FrameReader, LinkError, PROTOCOL, Role, ServerMessage, Topic, frame, type LinkEvent } from "../../../../host/core/src/link.ts";
import { killAll, tmpDir } from "../../../../host/leftovers.ts";
import { ccSanitized, linuxC } from "../../../../host/testing.ts";
import { MEM_B, buildHostLink, fakeMem } from "../../../runtime/tgd/test/hostbuild.ts";
import { readyLine, socketPipe } from "../../../../host/cli/src/adb.ts";
import { T, TOP, a, decode, encode, srv, txt, wire, type Packet, type Rr } from "./dns.ts";
import { PORT, Refused, pair, secure, type Phone } from "./netclient.ts";

const { after, afterEach, before, describe, test } = linuxC;
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const BIN = tmpDir("net-bin-");
const LINK = join(BIN, "tinkerglass_link"), NETWORK = join(BIN, "network"), MONO = join(BIN, "mono");
const HOST = "127.0.0.1", CODE = "0417";
const { link_pair_tries: TRIES, link_keys_max: KEYS_MAX, link_net_max: CONNS } = device.limits;
let procs: ChildProcess[] = [];
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until(f: () => boolean | Promise<boolean>, what: string, ms = 5000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(20)) if (await f()) return;
  throw new Error(`timed out waiting for ${what}`);
}

before(() => {
  buildHostLink(REPO, LINK);
  const cc = (bin: string, src: string) => { writeFileSync(`${bin}.c`, src); execFileSync("cc", ["-o", bin, `${bin}.c`]); };
  cc(NETWORK, "#include <unistd.h>\nint main(void) { sleep(60); return 0; }\n");
  cc(MONO, "#include <stdio.h>\n#include <time.h>\nint main(void) { struct timespec t; clock_gettime(CLOCK_BOOTTIME, &t); printf(\"%lld\", t.tv_sec * 1000LL + t.tv_nsec / 1000000); return 0; }\n");
});
afterEach(async () => { await killAll(procs); procs = []; });
after(() => rmSync(BIN, { recursive: true, force: true }));

const HELP = "x".repeat(500);
const SETTINGS = [
  "tinkerglass-settings\t1", "mod\tdemo\tDemo",
  "bool\tdemo\tfast\t0\tFast", "live\tdemo\tfast",
  "string\tdemo\tpsk\t\tPassword", "live\tdemo\tpsk", "secret\tdemo\tpsk",
  "string\tdemo\tname\tgoggles\tName",
  ...Array.from({ length: 13 }, (_, i) => [`bool\tdemo\tb${i}\t0\tB${i}`, `help\tdemo\tb${i}\t${HELP}`]).flat(),
];

interface Root { dir: string; run: string; pair: string; keys: string; network: string; version: string }
function makeRoot(): Root {
  const dir = tmpDir("net-"), data = join(dir, "data/tinkerglass"), version = join(dir, "vendor/tinkerglass/v1-test");
  for (const d of ["run/menu", "run/link", "run/network", "log", "config", "state"]) mkdirSync(join(data, d), { recursive: true });
  mkdirSync(join(version, "manifests"), { recursive: true });
  const config = Object.fromEntries(Array.from({ length: 13 }, (_, i) => ["b" + i, { type: "bool", help: HELP }]));
  writeFileSync(join(version, "manifests/demo.json"), JSON.stringify({ id: "demo", config }));
  writeFileSync(join(version, "menu"), "");
  writeFileSync(join(version, "settings"), SETTINGS.join("\n") + "\n");
  symlinkSync("v1-test", join(dir, "vendor/tinkerglass/current"));
  fakeMem(dir, { [MEM_B]: 0x01000000 });
  return { dir, version, run: join(data, "run"), pair: join(data, "run/link/pair"), keys: join(data, "state/link.keys"), network: join(data, "run/network/network.state") };
}

const log = (r: Root) => readFileSync(join(r.dir, "data/tinkerglass/log/tinkerglass.log"), "utf8");
async function startLink(r: Root, env: NodeJS.ProcessEnv = {}): Promise<ChildProcess> {
  const p = spawn(LINK, [r.version], { env: { ...process.env, ...env, TG_ROOT: r.dir }, stdio: "ignore" });
  procs.push(p);
  await until(() => existsSync(join(r.run, "link/link.lock")), "the link");
  await sleep(100);                                // it removes an old code at its start
  return p;
}
/** The Network mod with its link up. */
function networkUp(r: Root, start?: string): ChildProcess {
  const p = spawn(NETWORK, { stdio: "ignore" });
  procs.push(p);
  const stat = readFileSync(`/proc/${p.pid}/stat`, "utf8");
  start ??= stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
  writeFileSync(r.network, `state=up\nlink=wifi\nmode=hotspot\npid=${p.pid}\nstart=${start}\ninterface=wlan0\naddress=${HOST}\n`);
  return p;
}
/** The console showing a code. */
const showCode = (r: Root, ms = 60_000) => writeFileSync(r.pair, `${CODE} ${Number(execFileSync(MONO, { encoding: "utf8" })) + ms}\n`);
const open = () => new Promise<boolean>((ok) => {
  const s = connect(PORT, HOST, () => { s.destroy(); ok(true); });
  s.on("error", () => ok(false));
});
const listening = () => until(open, "the listener");
async function paired(r: Root, name = "My phone"): Promise<Phone> {
  showCode(r);
  await listening();
  return pair(HOST, CODE, name);
}
async function phone(p: Phone): Promise<ControlLink> {
  const l = new ControlLink(await secure(HOST, p.id, p.key));
  await l.hello(Role.PHONE_APP, "test phone", 4000);
  return l;
}
const status = (n: number) => (e: unknown) => e instanceof Refused && e.status === n;

describe("core.link over the network", { timeout: 90_000 }, () => {
  test("listens only while the Network mod's link is up and a phone is paired or may pair", async () => {
    const r = makeRoot();
    await startLink(r);
    const net = networkUp(r);
    await sleep(800);
    assert.equal(await open(), false, "nobody paired, no code shown");
    showCode(r);
    await listening();
    rmSync(r.pair);
    await until(async () => !(await open()), "the listener to close without a code");
    const p = await paired(r);
    assert.equal(await open(), true, "a paired phone");
    const l = await phone(p);
    net.kill("SIGKILL");
    await until(() => l.lost !== null || false, "the phone's connection to end with the link").catch(async () => { await assert.rejects(l.status(1000)); });
    assert.equal(await open(), false);
    networkUp(r, "1");                             // a reused pid: not the holder
    await sleep(800);
    assert.equal(await open(), false);
  });

  test("losing the network during the handshake closes the accepted connection", async () => {
    const r = makeRoot();
    await startLink(r);
    const net = networkUp(r);
    const p = await paired(r);
    const s = await secure(HOST, p.id, p.key, PORT, async () => {
      net.kill("SIGKILL");
      await until(async () => !(await open()), "the listener to close");
    });
    try {
      await until(() => s.sock.destroyed, "the pending connection to close", 2000);
    } finally { await s.close(); }
  });

  test("forgetting a phone during its proof prevents session startup", async () => {
    const r = makeRoot();
    await startLink(r);
    networkUp(r);
    const p = await paired(r);
    const s = await secure(HOST, p.id, p.key, PORT, async () => {
      writeFileSync(r.keys, "");
    });
    try {
      await until(() => s.sock.destroyed, "the forgotten connection to close", 2000);
      assert.doesNotMatch(log(r), /phone [0-9]+:/);
    } finally { await s.close(); }
  });

  test("directory sync failure withholds the new key and restores the previous phones", async () => {
    const r = makeRoot();
    await startLink(r, { TG_TEST_FSYNC_FAIL: "1" });
    networkUp(r);
    const previous = "01".repeat(8) + " " + "02".repeat(32) + " first\n";
    writeFileSync(r.keys, previous);
    showCode(r);
    await listening();
    await assert.rejects(pair(HOST, CODE, "second"), /closed|ECONNRESET/);
    assert.equal(readFileSync(r.keys, "utf8"), previous);
    assert.equal(readFileSync(r.pair, "utf8"), "save-failed\n");
  });

  test("a phone pairs once with the code, then uses its own key: status, settings, schema, events", async () => {
    const r = makeRoot();
    await startLink(r);
    networkUp(r);
    const p = await paired(r, "Zoé's phone");
    assert.equal(existsSync(r.pair), false, "the code worked once");
    assert.equal(statSync(r.keys).mode & 0o777, 0o600);
    assert.match(readFileSync(r.keys, "utf8"), /^[0-9a-f]{16} [0-9a-f]{64} Zoé's phone\n$/);
    await assert.rejects(pair(HOST, CODE, "again"), status(2));
    const l = await phone(p);
    assert.ok(l.welcome);
    assert.equal((await l.status()).version, "test");
    const set = await l.setConfig("demo", { fast: "1", psk: "hunter22" }, true);
    assert.deepEqual(set.values, [{ key: "fast", value: "1", hidden: false }, { key: "psk", value: "", hidden: true }]);
    assert.match(readFileSync(join(r.dir, "data/tinkerglass/config/demo.conf"), "utf8"), /psk=hunter22/);
    const values = (await l.getConfig("demo")).mods[0].values;
    assert.deepEqual(values.slice(0, 3), [{ key: "fast", value: "1", hidden: false }, { key: "psk", value: "", hidden: true }, { key: "name", value: "goggles", hidden: false }]);
    assert.equal((await l.getConfig()).mods[0].values[1].hidden, true);
    // The password mark and subsequent fields can lie beyond the former 64 KiB limit.
    const settings = join(r.version, "settings");
    const full = readFileSync(settings);
    const large = full.toString().replace("secret\tdemo", ("help\tdemo\tpsk\t" + HELP + "\n").repeat(140) + "secret\tdemo");
    writeFileSync(settings, large);
    assert.equal((await l.getConfig("demo")).mods[0].values[1].hidden, true);
    assert.equal((await l.setConfig("demo", { name: "large" }, true)).values[0].value, "large");
    writeFileSync(settings, large.slice(0, large.indexOf("secret\tdemo") + 3));
    await assert.rejects(l.getConfig("demo"), /no settings/);
    writeFileSync(settings, full);
    const cleared = await l.setConfig("demo", { psk: "" }, true);
    assert.deepEqual(cleared.values, [{ key: "psk", value: "", hidden: false }], "empty is not hidden");
    const manifest = JSON.parse((await l.getManifest("demo")).manifest);
    assert.equal(manifest.config.b12.help, HELP, "an answer of several KB");
    const events: LinkEvent[] = [];
    l.onEvent((e) => events.push(e));
    await l.subscribe([Topic.CONFIG, Topic.LOG]);
    await sleep(700);
    writeFileSync(join(r.dir, "data/tinkerglass/config/demo.conf"), "fast=0\n");
    await until(() => events.length > 0, "the config event");
    await sleep(700);
    assert.ok(!JSON.stringify(events).includes("\"log\""), "no log for a phone");
    assert.doesNotMatch(log(r), new RegExp(`hunter22|\\s${CODE}\\b|${Buffer.from(p.key).toString("hex")}`));
    await l.close();
  });

  test("everything that is not for a phone is denied, requests of a newer schema too", async () => {
    const r = makeRoot();
    await startLink(r);
    networkUp(r);
    const p = await paired(r);
    const s = await secure(HOST, p.id, p.key);
    await s.send(frame(ClientMessage.encode({ body: { $case: "hello", value: { role: Role.PHONE_APP, protocol: PROTOCOL, client: "test" } } }).finish()));
    await s.recv();
    const ask = async (field: number) => {           // Request{id 9, that request with nothing set}
      const tag = field < 16 ? [field << 3 | 2] : [(field << 3 | 2) & 0x7f | 0x80, field >> 4];
      await s.send(frame(Uint8Array.from([0x12, 2 + tag.length + 1, 0x08, 9, ...tag, 0])));
      return (ServerMessage.decode((await s.recv()).subarray(8)).body as { value: { code: number } }).value.code;
    };
    const proto = readFileSync(join(REPO, "contract/tinkerglass-control.proto"), "utf8");
    const requests = [...proto.match(/message Request \{[\s\S]*?\n\}/)![0].matchAll(/^ {4}\w+ (\w+) = (\d+);/gm)].map((m) => [m[1], Number(m[2])] as const);
    assert.ok(requests.length > 20);
    const allowed = [];
    for (const [name, field] of requests) if (await ask(field) !== Code.DENIED) allowed.push(name);
    assert.deepEqual(allowed, ["launch", "status", "get_config", "set_config", "reload", "get_manifest", "power"]);
    await s.send(frame(Uint8Array.from([0x12, 0x05, 0x08, 0x07, 0xf2, 0x01, 0x00])));   // Request{id 7, field 30}
    const got = ServerMessage.decode((await s.recv()).subarray(8));
    assert.equal((got.body as { value: { code: number } }).value.code, Code.DENIED);
    await s.close();
  });

  test("a phone starts apps, but passes no arguments except Screen Cast's two", async () => {
    const r = makeRoot(), menu = join(r.run, "menu"), taken = join(r.run, "taken");
    const row = (id: string, args = "") => `${id}\t100\tApp\t\t\tmods/${id.split(".")[0]}/bin/app\t${args}`;
    writeFileSync(join(r.version, "menu"), ["pcdisplay.0", "screencast.0", "screencast.1", "demo.0"].map((id) => row(id)).join("\n") + "\n");
    for (const mod of ["pcdisplay", "screencast", "demo"]) {
      mkdirSync(join(r.version, "mods", mod, "bin"), { recursive: true });
      copyFileSync(NETWORK, join(r.version, "mods", mod, "bin/app"));   // a program that sleeps
    }
    const lines: string[] = [];
    const timer = setInterval(() => {                // core.menu: takes a request and starts the app
      for (const f of readdirSync(menu).filter((n) => n.startsWith("launch-"))) {
        renameSync(join(menu, f), taken);
        const line = readFileSync(taken, "utf8").trim();
        lines.push(line);
        const p = spawn(join(r.version, "mods", line.split(".")[0], "bin/app"), { stdio: "ignore" });
        procs.push(p);
        setTimeout(() => p.kill("SIGKILL"), 400);
      }
    }, 10);
    try {
      await startLink(r);
      networkUp(r);
      const l = await phone(await paired(r));
      const denied = async (entry: string, ...args: string[]) => {
        await assert.rejects(l.launch({ entry, args, replace: true }), (e: LinkError) => e.code === Code.DENIED, `${entry} ${args.join(" ")}`);
        assert.deepEqual(lines, [], "no launch request is written");
      };
      for (const entry of ["pcdisplay", "pcdisplay.0"]) {
        await denied(entry, "-l", "/data/tinkerglass/config/x");
        await denied(entry, "-p", "5000", "-A");
        await denied(entry, "--network");
      }
      for (const entry of ["screencast", "screencast.0"]) {
        for (const args of [["--usb"], ["--network", "--stop"], ["--network", "--network"], ["-l", "/x"], ["--network=1"], ["--networ"]]) await denied(entry, ...args);
      }
      await denied("screencast.1", "--network");     // the entry decides, not the mod's name
      const starts = async (link: ControlLink, want: string, entry: string, ...args: string[]) => {
        await link.launch({ entry, args, replace: true });
        assert.deepEqual(lines.splice(0), [want]);
      };
      await starts(l, "screencast.0 --network", "screencast", "--network");
      await starts(l, "screencast.0 --stop", "screencast.0", "--stop");
      for (const id of ["pcdisplay.0", "screencast.0", "demo.0"]) await starts(l, id, id);
      await l.close();
      // a host over ADB: any argument, as before
      const name = `net-test-${process.pid}`;
      const server = spawn(LINK, ["--socket", name], { env: { ...process.env, TG_ROOT: r.dir }, stdio: ["pipe", "pipe", "pipe"] });
      procs.push(server);
      await readyLine(server, `listening ${name}`, 5000, "the server");
      const host = new ControlLink(socketPipe(connect({ path: `\0${name}` }), server, "the server"));
      await host.hello(Role.CLI, "test", 4000);
      await starts(host, "pcdisplay.0 -l /tmp/log", "pcdisplay", "-l", "/tmp/log");
      await starts(host, "pcdisplay.0 -p 5000 -A", "pcdisplay", "-p", "5000", "-A");
      await starts(host, "screencast.0 --usb extra", "screencast", "--usb", "extra");
      await host.close();
    } finally { clearInterval(timer); }
  });

  test("a key-file read error cannot replace the stored phones", async () => {
    const r = makeRoot();
    await startLink(r);
    networkUp(r);
    const p = await paired(r);
    showCode(r);
    const s = await secure(HOST, Buffer.alloc(8), CODE);
    renameSync(r.keys, r.keys + ".saved");
    symlinkSync(r.keys, r.keys); // ELOOP, while rename over this path would succeed
    await s.send(Buffer.from("second"));
    await assert.rejects(s.recv(), /closed|ECONNRESET/);
    await s.close();
    assert.throws(() => statSync(r.keys), { code: "ELOOP" });
    renameSync(r.keys + ".saved", r.keys);
    await listening();
    await (await phone(p)).close();
  });

  test("wrong codes: refused, and after a few the code ends; a code runs out; bad names do not pair", async () => {
    const r = makeRoot();
    await startLink(r);
    networkUp(r);
    showCode(r);
    await listening();
    for (const name of ["", "a\nb", "x".repeat(41), Uint8Array.from([0xff]), Uint8Array.from([0x61, 0xc3]), Uint8Array.from([0xed, 0xa0, 0x80])])
      await assert.rejects(pair(HOST, CODE, name), /closed|ECONNRESET/, `name ${JSON.stringify(name)}`);
    assert.ok(existsSync(r.pair), "the code was right: it stays");
    for (let i = 0; i < TRIES; i++) {
      assert.ok(existsSync(r.pair), `after ${i} wrong codes`);
      if (i % 2) await assert.rejects(pair(HOST, "0418", "guess"), /wrong code/);
      else {                                       // a share that gives a zero key, and no proof
        const s = connect(PORT, HOST);
        s.on("error", () => {});
        s.write(Buffer.concat([Buffer.from("TGL1"), Buffer.alloc(8), randomBytes(32), Buffer.alloc(64)]));
        await new Promise((ok) => s.on("data", () => {}).on("close", ok));
      }
    }
    await until(() => !existsSync(r.pair), "the code to end");
    assert.match(log(r), new RegExp(`pairing ended after ${TRIES} wrong codes`));
    // several at once get no more tries, and one that started in time is refused once the code ended
    showCode(r);
    await listening();
    const codes = ["1111", "2222", "3333"];
    for (let i = 0; i < 3 && existsSync(r.pair); i++) await Promise.allSettled(codes.map((c) => pair(HOST, c, "guess")));
    assert.equal(existsSync(r.pair), false);
    assert.equal(log(r).match(/pairing ended/g)!.length, 2);
    assert.equal(existsSync(r.keys), false);
    showCode(r, 900);
    await listening();
    await sleep(1000);
    await assert.rejects(pair(HOST, CODE, "late"));
    assert.equal(existsSync(r.keys), false);
    showCode(r);
    await listening();
    await assert.rejects(pair(HOST, "4170", "typo"), /wrong code/);
  });

  test("a changed, replayed or oversized record ends the connection; unknown phones and a full house are told", async () => {
    const r = makeRoot();
    await startLink(r);
    networkUp(r);
    const p = await paired(r);
    const hello = frame(ClientMessage.encode({ body: { $case: "hello", value: { role: Role.PHONE_APP, protocol: PROTOCOL, client: "x" } } }).finish());
    for (const spoil of [(b: Buffer) => { b[6] ^= 1; return b; }, (b: Buffer) => { b[b.length - 1] ^= 1; return b; }, (b: Buffer) => { b.writeUInt32LE(0); return b; },
      (b: Buffer) => { b.writeUInt32LE(0xffffffff); return b; }]) {
      const s = await secure(HOST, p.id, p.key);
      s.sock.write(spoil(s.seal(hello)));
      await assert.rejects(s.recv(), /closed|ECONNRESET/);
      await sleep(300);                            // its place is free again
    }
    const s = await secure(HOST, p.id, p.key);
    const once = s.seal(hello);
    s.sock.write(once);
    await s.recv();
    s.sock.write(once);
    await assert.rejects(s.recv(), /closed|ECONNRESET/, "replayed");
    await assert.rejects(secure(HOST, randomBytes(8), p.key), status(1));
    await assert.rejects(secure(HOST, p.id, randomBytes(32)), /do not know the key/);
    await sleep(700);                              // the connections above have left
    // one byte at a time, and two frames in one record
    const slow = await secure(HOST, p.id, p.key);
    for (const b of slow.seal(Buffer.concat([hello, hello]))) { slow.sock.write(Uint8Array.of(b)); await sleep(1); }
    const answers = new FrameReader();
    for (let n = 0; n < 2;) n += answers.push(await slow.recv()).length;
    const more = await Promise.all(Array.from({ length: CONNS - 1 }, () => phone(p)));
    for (const l of more) assert.equal((await l.status()).version, "test");
    await assert.rejects(secure(HOST, p.id, p.key), status(3));
    await Promise.all(more.map((l) => l.close()));
    await slow.close();
    await until(async () => { try { await (await phone(p)).close(); return true; } catch { return false; } }, "a free place");
  });

  test("a forgotten phone is cut off; the session's end is announced; no more phones than fit", async () => {
    const r = makeRoot();
    const server = await startLink(r);
    networkUp(r);
    const p = await paired(r, "one");
    const second = await paired(r, "two");
    const l = await phone(p), l2 = await phone(second);
    writeFileSync(r.keys, readFileSync(r.keys, "utf8").split("\n").slice(1).join("\n"));   // "one" goes
    await until(async () => { try { await l.status(500); return false; } catch { return true; } }, "the forgotten phone to be cut off");
    await assert.rejects(secure(HOST, p.id, p.key), status(1));
    await l2.status();
    for (let i = 1; i < KEYS_MAX; i++) await paired(r, `phone ${i}`);
    await assert.rejects(paired(r, "one too many"));
    assert.match(log(r), /cannot pair "one too many": too many phones/);
    const events: LinkEvent[] = [];
    l2.onEvent((e) => events.push(e));
    await l2.status();
    const gone = new Promise((ok) => server.on("exit", ok));
    const t0 = Date.now();
    server.kill("SIGTERM");
    await gone;
    assert.ok(Date.now() - t0 < 2500, "it ends in time");
    await until(() => /the session stops or restarts/.test(JSON.stringify(events)), "the Closing event");
    assert.equal((await l2.getConfig("demo").catch((e: LinkError) => e)) instanceof Error, true);
  });
});

const SERVICE = ["_tinkerglass", "_tcp", "local"], META = ["_services", "_dns-sd", "_udp", "local"];
const { port: MDNS, group: GROUP } = device.mdns;

/** Something on the network that speaks mDNS. On 127.0.0.1 it hears the group; on another loopback address, or another
 *  port, only what is sent to it alone (so that the goggles' socket and its own do not share an address). */
class Peer {
  readonly got: Packet[] = [];
  readonly raw: Buffer[] = [];
  readonly sock: Socket;
  private constructor(sock: Socket) {
    this.sock = sock;
    sock.on("message", (b, from) => {
      if (from.address !== HOST || from.port !== MDNS || sent.has(b.toString("latin1")) || !(b.readUInt16BE(2) & 0x8000)) return;
      this.raw.push(b);
      this.got.push(decode(b));
    });
  }
  static async open(address = "0.0.0.0", port = MDNS): Promise<Peer> {
    const sock = createSocket({ type: "udp4", reuseAddr: true });
    await new Promise<void>((ok, fail) => { sock.once("error", fail); sock.bind(port, address, ok); });
    if (address === "0.0.0.0") sock.addMembership(GROUP, HOST);
    sock.setMulticastInterface(HOST);
    const p = new Peer(sock);
    peers.push(p);
    return p;
  }
  send(b: Buffer) { sent.add(b.toString("latin1")); return new Promise<void>((ok, fail) => this.sock.send(b, MDNS, GROUP, (e) => (e ? fail(e) : ok()))); }
  ask(...questions: [string[], number, number?][]) { return this.send(encode({ questions: questions.map(([name, type, cls]) => ({ name, type, cls })) })); }
  /** The first packet from now on, or from the start with `all`, that `f` picks. */
  async next(f: (p: Packet) => boolean, what: string, ms = 3000): Promise<Packet> {
    await until(() => this.got.some(f), what, ms);
    const i = this.got.findIndex(f);
    return this.got.splice(0, i + 1).at(-1)!;
  }
}
let peers: Peer[] = [];
const sent = new Set<string>();                    // what peers sent: they hear each other, and themselves
afterEach(() => { for (const p of peers) p.sock.close(); peers = []; sent.clear(); });
const stopped = (p: ChildProcess) => { const gone = new Promise((ok) => p.once("exit", ok)); p.kill("SIGTERM"); return gone; };

const all = (p: Packet) => [...p.answers, ...p.additional];
const has = (type: number, ttl?: number) => (p: Packet) => p.answers.some((r) => r.type === type && (ttl === undefined || r.ttl === ttl));
const announced = (p: Packet) => p.answers.length === 4 && p.answers.every((r) => r.ttl > 0);
const idOf = (r: Root) => readFileSync(join(dirname(r.keys), "link.id"), "utf8").trim();
const show = (r: Rr) => [r.name.join("."), r.type, r.cls, r.ttl, r.data.toString("hex")];

/** The goggles' records, as the contract with the phone apps has them. */
function expected(id: string, instance = `tinkerglass ${id.slice(0, 4)}`, host = `tinkerglass-${id.slice(0, 4)}`): Rr[] {
  const inst = [instance, ...SERVICE], h = [host, "local"];
  return [
    { name: SERVICE, type: T.PTR, cls: 1, ttl: 4500, data: wire(inst) },
    { name: inst, type: T.SRV, cls: 1 | TOP, ttl: 120, data: srv(PORT, h) },
    { name: inst, type: T.TXT, cls: 1 | TOP, ttl: 4500, data: txt("txtvers=1", `id=${id}`) },
    { name: h, type: T.A, cls: 1 | TOP, ttl: 120, data: a(HOST) },
  ];
}
/** The goggles with a phone paired, announced. */
async function onAir(r = makeRoot()): Promise<{ r: Root; id: string; peer: Peer; server: ChildProcess; net: ChildProcess }> {
  writeFileSync(r.keys, `${"0".repeat(16)} ${"1".repeat(64)} My phone\n`);
  const peer = await Peer.open(), server = await startLink(r), net = networkUp(r);
  await peer.next(announced, "the announcement");
  return { r, id: idOf(r), peer, server, net };
}

describe("finding the goggles (Bonjour)", { timeout: 90_000 }, () => {
  test("announced twice with the contract's names, data and lifetimes, only while the listener is open", async () => {
    const r = makeRoot();
    const peer = await Peer.open();
    const server = await startLink(r);
    const net = networkUp(r);
    await sleep(1800);
    assert.equal(peer.got.length, 0, "nobody paired, no code: nothing listens, nothing is said");
    assert.equal(existsSync(join(dirname(r.keys), "link.id")), false);
    showCode(r);
    const first = await peer.next(announced, "the announcement"), id = idOf(r);
    assert.match(id, /^[0-9a-f]{16}$/);
    assert.deepEqual(first.answers.map(show), expected(id).map(show));
    assert.equal(first.flags, 0x8400);
    assert.equal(first.id, 0);
    assert.deepEqual((await peer.next(announced, "the second one")).answers.map(show), expected(id).map(show));
    assert.ok(await open());
    const p = await pair(HOST, CODE, "My phone");
    assert.notEqual(Buffer.from(p.id).toString("hex"), id, "not a pairing id");
    const text = Buffer.concat(peer.raw).toString("latin1");
    assert.doesNotMatch(text, /My phone|wifi|hotspot/);
    // the link goes: goodbye
    net.kill("SIGKILL");
    const bye = await peer.next(has(T.PTR, 0), "the goodbye");
    assert.deepEqual(bye.answers.map(show), expected(id).map((x) => show({ ...x, ttl: 0 })));
    await until(async () => !(await open()), "the listener to close");
    await peer.ask([SERVICE, T.PTR]);
    await sleep(400);
    assert.equal(peer.got.length, 0, "silent without the listener");
    // and comes back, with the same id; a clean stop says goodbye too
    networkUp(r);
    assert.deepEqual((await peer.next(announced, "a new announcement")).answers.map(show), expected(id).map(show));
    await stopped(server);
    await peer.next(has(T.PTR, 0), "the goodbye at the stop");
    await startLink(r);
    assert.deepEqual((await peer.next(announced, "the next session's")).answers.map(show), expected(id).map(show), "the id survives a restart");
    rmSync(r.keys);                                // "Forget all phones", and no code is shown
    await peer.next(has(T.PTR, 0), "the goodbye after the last phone");
  });

  test("answers PTR, SRV, TXT, A and the list of services; not what the phone knows, nor other names", async () => {
    const { id, peer } = await onAir();
    const [ptr, service, text, address] = expected(id);
    await peer.next(announced, "the second announcement");
    await sleep(1050);                             // a record is multicast at most once a second
    await peer.ask([SERVICE, T.PTR]);
    let p = await peer.next(has(T.PTR), "PTR");
    assert.deepEqual([p.answers.map(show), p.additional.map(show)], [[show(ptr)], [service, text, address].map(show)]);
    await sleep(1050);
    await peer.ask([["TINKERGLASS " + id.slice(0, 4).toUpperCase(), "_TinkerGlass", "_TCP", "Local"], T.SRV]);
    p = await peer.next(has(T.SRV), "SRV, whatever the case");
    assert.deepEqual([p.answers.map(show), p.additional.map(show)], [[show(service)], [show(address)]]);
    await peer.ask([text.name, T.TXT]);
    assert.deepEqual((await peer.next(has(T.TXT), "TXT")).answers.map(show), [show(text)]);
    await sleep(1050);
    await peer.ask([address.name, T.A]);
    assert.deepEqual((await peer.next(has(T.A), "A")).answers.map(show), [show(address)]);
    await peer.ask([META, T.PTR]);
    p = await peer.next(has(T.PTR), "the list of services");
    assert.deepEqual(p.answers.map(show), [show({ name: META, type: T.PTR, cls: 1, ttl: 4500, data: wire(SERVICE) })]);
    await sleep(1050);
    await peer.ask([["_http", "_tcp", "local"], T.PTR], [["other", "local"], T.A], [address.name, 28], [SERVICE, T.PTR, 3]);
    await peer.send(encode({ questions: [{ name: SERVICE, type: T.PTR }], answers: [ptr] }));
    await peer.send(encode({ flags: 0x2800, questions: [{ name: SERVICE, type: T.PTR }] }));
    await sleep(500);
    assert.equal(peer.got.length, 0);
    await peer.send(encode({ questions: [{ name: SERVICE, type: T.PTR }], answers: [{ ...ptr, ttl: 100 }] }));
    await peer.next(has(T.PTR), "an answer where what it knows is about to expire");
  });

  test("answers alone to who asks for it; a plain DNS client gets its question back and short lifetimes; one packet a second to all", async () => {
    const { id, peer } = await onAir();
    const [ptr, service, text, address] = expected(id);
    await peer.next(announced, "the second announcement");
    const alone = await Peer.open("127.0.0.2"), plain = await Peer.open("127.0.0.3", 0);
    peer.got.length = 0;
    await alone.ask([SERVICE, T.PTR, 1 | TOP]);
    const p = await alone.next(has(T.PTR), "a unicast answer");
    assert.deepEqual(all(p).map(show), [ptr, service, text, address].map(show));
    await plain.send(encode({ id: 0x1234, flags: 0x0100, questions: [{ name: SERVICE, type: T.PTR }] }));
    const q = await plain.next(has(T.PTR), "an answer for a plain client");
    assert.equal(q.id, 0x1234);
    assert.deepEqual(q.questions, [{ name: SERVICE, type: T.PTR, cls: 1 }]);
    assert.deepEqual(all(q).map(show), [ptr, service, text, address].map((r) => show({ ...r, cls: 1, ttl: 10 })));
    await sleep(300);
    assert.equal(peer.got.length, 0, "neither went to everyone");
    await alone.ask([META, T.PTR, 1 | TOP]);
    await peer.next(has(T.PTR), "a record nobody heard lately goes to everyone");
    await sleep(1050);
    for (let i = 0; i < 300; i++) { await peer.ask([SERVICE, T.PTR], [address.name, T.A]); if (i % 10 === 0) await sleep(50); }
    await sleep(200);
    assert.ok(peer.got.length >= 1 && peer.got.length <= 4, `${peer.got.length} answers to 300 questions in 1.5 s`);
    for (const b of [...peer.raw, ...alone.raw, ...plain.raw]) assert.ok(b.length <= 512, `${b.length} bytes`);
  });

  test("a name that is taken: another one, for the instance and for the host; a later conflict is asked about again", async () => {
    const r = makeRoot();
    writeFileSync(join(dirname(r.keys), "link.id"), "cafe0123456789ab\n");
    const id = "cafe0123456789ab", [, service, , address] = expected(id);
    writeFileSync(r.keys, `${"0".repeat(16)} ${"1".repeat(64)} My phone\n`);
    const peer = await Peer.open();
    // other goggles hold both names: they answer the probe
    let defend = true, probes = 0;
    peer.sock.on("message", (b) => {
      if (sent.has(b.toString("latin1")) || b.readUInt16BE(2) & 0x8000) return;
      const p = decode(b);
      if (!p.authority.length) return;
      probes++;
      if (defend && p.questions.some((q) => q.name.join() === service.name.join()))
        void peer.send(encode({ flags: 0x8400, answers: [{ ...service, data: srv(PORT, ["elsewhere", "local"]) }, { ...address, data: a("127.0.0.9") }] }));
    });
    const server = await startLink(r);
    networkUp(r);
    const second = expected(id, "tinkerglass cafe (2)", "tinkerglass-cafe-2");
    assert.deepEqual((await peer.next(announced, "the announcement")).answers.map(show), second.map(show));
    assert.ok(probes >= 4, "one for the taken name, three for the next");
    assert.match(log(r), /bonjour: the name is taken/);
    // after that: someone claims the new host name for another address. It asks again, and keeps it if nobody answers.
    await peer.next(announced, "the second announcement");
    probes = 0;
    await peer.send(encode({ flags: 0x8400, answers: [{ ...second[3], data: a("127.0.0.9") }] }));
    assert.deepEqual((await peer.next(announced, "the announcement after asking")).answers.map(show), second.map(show));
    assert.equal(probes, 3);
    // a goodbye, our own data and another type are no conflict
    probes = 0;
    await peer.send(encode({ flags: 0x8400, answers: [{ ...second[3], ttl: 0, data: a("127.0.0.9") }, second[1], { ...second[3], type: 28, data: Buffer.alloc(16) }] }));
    await sleep(600);
    assert.equal(probes, 0);
    await stopped(server);
    await peer.next(has(T.PTR, 0), "the goodbye");
    // two ask for the same name at once: the later address keeps it, the earlier asks again a second later
    defend = false;
    for (const [rival, wins] of [["127.0.0.0", true], ["127.0.0.200", false]] as const) {
      const mine = expected(id);
      let at = 0;
      const rivalAsks = (b: Buffer) => {
        if (sent.has(b.toString("latin1")) || b.readUInt16BE(2) & 0x8000 || at) return;
        at = Date.now();
        void peer.send(encode({ questions: [{ name: address.name, type: T.ANY }], authority: [{ ...address, data: a(rival) }] }));
      };
      peer.sock.on("message", rivalAsks);
      const s = await startLink(r);
      assert.deepEqual((await peer.next(announced, "the announcement", 5000)).answers.map(show), mine.map(show));
      assert.equal(Date.now() - at < 1000, wins, `${Date.now() - at} ms after ${rival} asked`);
      peer.sock.off("message", rivalAsks);
      await stopped(s);
      await peer.next(has(T.PTR, 0), "the goodbye");
    }
  });

  test("truncated, looping, oversized and random packets change nothing", async () => {
    const { r, id, peer, server } = await onAir();
    await peer.next(announced, "the second announcement");
    const head = (...n: number[]) => Buffer.from([0, 0, 0, 0, ...n.flatMap((x) => [x >> 8, x & 255])]);
    const tail = Buffer.from([0, 12, 0, 1]), good = encode({ questions: [{ name: SERVICE, type: T.PTR }] });
    const bad: Buffer[] = [
      Buffer.alloc(0), Buffer.alloc(11), Buffer.alloc(12, 0xff),
      ...Array.from({ length: good.length - 1 }, (_, i) => good.subarray(0, i + 1)),
      Buffer.concat([head(1, 0, 0, 0), Buffer.from([0xc0, 12]), tail]),                         // itself
      Buffer.concat([head(1, 0, 0, 0), Buffer.from([0xc0, 14, 0xc0, 12]), tail]),               // each other
      Buffer.concat([head(1, 0, 0, 0), Buffer.from([1, 0x61, 0xc0, 12]), tail]),                // a name that grows
      Buffer.concat([head(1, 0, 0, 0), Buffer.from([0xff, 0xff]), tail]),                       // past the end
      Buffer.concat([head(1, 0, 0, 0), Buffer.from([0x40, 0x61, 0]), tail]),                    // no such label
      Buffer.concat([head(1, 0, 0, 0), ...Array.from({ length: 5 }, () => Buffer.concat([Buffer.from([63]), Buffer.alloc(63, 0x61)])), Buffer.from([0]), tail]),
      Buffer.concat([head(65535, 65535, 65535, 65535), wire(SERVICE), tail]),
      encode({ flags: 0x8400, answers: [{ ...expected(id)[1], data: Buffer.from([0, 0, 0]) }] }),
      Buffer.concat([good, randomBytes(9000)]),                                                 // longer than any may be
    ];
    for (const b of bad) await peer.send(b);
    for (let i = 0; i < 3000; i++) {
      const b = i % 2 ? randomBytes(i % 200) : Buffer.from(encode({ flags: i % 4 ? 0x8400 : 0, questions: [{ name: SERVICE, type: T.PTR }], answers: expected(id) }));
      if (!(i % 2)) for (let k = 0; k < 4; k++) b[12 + Math.floor(Math.random() * (b.length - 12))] = Math.random() * 256;
      await peer.send(b);
      if (i % 16 === 0) await sleep(5);
    }
    assert.equal(server.exitCode, null);
    await until(async () => { await peer.ask([SERVICE, T.PTR]); await sleep(300); return peer.got.some((p) => p.answers.some((x) => x.name.join() === SERVICE.join())); }, "an answer after all that", 15_000);
    assert.equal(await open(), true);
    assert.equal(idOf(r), id);
  });

  test("the parser alone, with damaged packets", () => {
    const bin = join(BIN, "mdns_driver"), link = join(REPO, "device/core/link");
    ccSanitized(bin, join(link, "test/mdns_driver.c"), ["-DTG_HOST", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-format-truncation", "-std=gnu11",
      "-I", join(REPO, "device/sdk"), "-I", join(REPO, "device/runtime/common"), join(link, "crypto.c"), join(REPO, "device/runtime/common/tgc.c")]);
    const said = /conflicts (\d+) answers (\d+)/.exec(execFileSync(bin, ["200000", String(1 + Math.floor(Math.random() * 1e9))], { encoding: "utf8" }))!;
    assert.ok(Number(said[1]) > 100 && Number(said[2]) > 100, `packets that still count: ${said[0]}`);
  });

  test("without Bonjour the goggles still serve phones, and say why once", async () => {
    const holder = createSocket({ type: "udp4" });            // another program has the port for itself
    await new Promise<void>((ok) => { holder.bind({ port: MDNS, exclusive: true }, ok); });
    try {
      const r = makeRoot();
      await startLink(r);
      let net = networkUp(r);
      const l = await phone(await paired(r));
      await l.status();
      await l.close();
      net.kill("SIGKILL");
      await until(async () => !(await open()), "the listener to close");
      net = networkUp(r);
      await listening();
      assert.equal(log(r).match(/bonjour: /g)?.length, 1);
      assert.match(log(r), / W .*bonjour: phones have to be told the address: Address already in use/);
    } finally { holder.close(); }
  });
});
