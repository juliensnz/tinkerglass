// Host tests for core.link over the network: the host build with a Network mod's state file that
// names 127.0.0.1, and netclient.ts as the phone (Node's crypto against ours).
import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { device } from "../../../../host/core/src/contract.ts";
import { ClientMessage, Code, ControlLink, FrameReader, LinkError, PROTOCOL, Role, ServerMessage, Topic, frame, type LinkEvent } from "../../../../host/core/src/link.ts";
import { killAll, tmpDir } from "../../../../host/leftovers.ts";
import { linuxC } from "../../../../host/testing.ts";
import { MEM_B, buildHostLink, fakeMem } from "../../../runtime/tgd/test/hostbuild.ts";
import { readyLine, socketPipe } from "../../../../host/cli/src/adb.ts";
import { PORT, Refused, pair, secure, type Phone } from "./netclient.ts";

const { after, afterEach, before, describe, test } = linuxC;
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const BIN = tmpDir("net-bin-");
const LINK = join(BIN, "tinkerglass_link"), NETWORK = join(BIN, "network"), MONO = join(BIN, "mono");
const HOST = "127.0.0.1", CODE = "ABCD2345";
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
  mkdirSync(version, { recursive: true });
  writeFileSync(join(version, "menu"), "");
  writeFileSync(join(version, "settings"), SETTINGS.join("\n") + "\n");
  symlinkSync("v1-test", join(dir, "vendor/tinkerglass/current"));
  fakeMem(dir, { [MEM_B]: 0x01000000 });
  return { dir, version, run: join(data, "run"), pair: join(data, "run/link/pair"), keys: join(data, "state/link.keys"), network: join(data, "run/network/network.state") };
}

const log = (r: Root) => readFileSync(join(r.dir, "data/tinkerglass/log/tinkerglass.log"), "utf8");
async function startLink(r: Root): Promise<ChildProcess> {
  const p = spawn(LINK, [r.version], { env: { ...process.env, TG_ROOT: r.dir }, stdio: "ignore" });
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
    assert.ok(l.welcome!.interface >= 2);
    assert.equal((await l.status()).version, "test");
    const set = await l.setConfig("demo", { fast: "1", psk: "hunter22" }, true);
    assert.deepEqual(set.values, [{ key: "fast", value: "1", hidden: false }, { key: "psk", value: "", hidden: true }]);
    assert.match(readFileSync(join(r.dir, "data/tinkerglass/config/demo.conf"), "utf8"), /psk=hunter22/);
    const values = (await l.getConfig("demo")).mods[0].values;
    assert.deepEqual(values.slice(0, 3), [{ key: "fast", value: "1", hidden: false }, { key: "psk", value: "", hidden: true }, { key: "name", value: "goggles", hidden: false }]);
    assert.equal((await l.getConfig()).mods[0].values[1].hidden, true);
    const cleared = await l.setConfig("demo", { psk: "" }, true);
    assert.deepEqual(cleared.values, [{ key: "psk", value: "", hidden: false }], "empty is not hidden");
    const schema = await l.getSchema("demo");
    assert.equal(schema.fields.length, 16);
    assert.equal(schema.fields[15].help, HELP, "an answer of several KB");
    const events: LinkEvent[] = [];
    l.onEvent((e) => events.push(e));
    await l.subscribe([Topic.CONFIG, Topic.LOG]);
    await sleep(700);
    writeFileSync(join(r.dir, "data/tinkerglass/config/demo.conf"), "fast=0\n");
    await until(() => events.length > 0, "the config event");
    await sleep(700);
    assert.ok(!JSON.stringify(events).includes("\"log\""), "no log for a phone");
    assert.doesNotMatch(log(r), new RegExp(`hunter22|${CODE}|${Buffer.from(p.key).toString("hex")}`));
    await l.close();
  });

  test("everything that is not for a phone is denied, requests of a newer schema too", async () => {
    const r = makeRoot();
    await startLink(r);
    networkUp(r);
    const p = await paired(r);
    const s = await secure(HOST, p.id, p.key);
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
    assert.deepEqual(allowed, ["launch", "status", "get_config", "set_config", "reload", "get_schema", "power"]);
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
      // a wrong code is seen by the phone first, so prove a wrong one to the goggles by hand
      const s = connect(PORT, HOST);
      s.on("error", () => {});
      s.write(Buffer.concat([Buffer.from("TGL1"), Buffer.alloc(8), randomBytes(32), randomBytes(32)]));
      await new Promise((ok) => s.on("data", () => {}).on("close", ok));
    }
    await until(() => !existsSync(r.pair), "the code to end");
    assert.match(log(r), /pairing ended after 10 wrong codes/);
    showCode(r, 900);
    await listening();
    await sleep(1000);
    await assert.rejects(pair(HOST, CODE, "late"));
    assert.equal(existsSync(r.keys), false);
    showCode(r);
    await listening();
    await assert.rejects(pair(HOST, "ABCD2346", "typo"), /do not know the key/);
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
    assert.equal(new Set(more.map((l) => l.welcome!.interface)).size, CONNS - 1);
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
