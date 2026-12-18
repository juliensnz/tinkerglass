// The console built for the host as goggles for tg ui's tests: tg_ui writes its state under a temp
// root, a fake `sendevent` turns the device transport's key presses into lines on the console's
// stdin (TG_UI_KEYS=-), and every shell command of the transport runs here with /data mapped.
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { device } from "../../../../host/core/src/contract.ts";
import type { Device } from "../../../../host/core/src/device.ts";
import { validateManifest } from "../../../../host/core/src/mod/manifest.ts";
import { menuText, settingsText } from "../../../../host/core/src/plan.ts";
import type { BundleMod } from "../../../../host/core/src/bundle.ts";
import { deviceTransport, UiDriver, type UiTransport } from "../../../../host/core/src/ui.ts";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");

/** Compile the console for this machine into `bin`. */
export function buildConsole(bin: string) {
  execFileSync("cc", ["-DTG_HOST", "-O1", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-format-truncation", "-std=gnu11",
    "-I", join(REPO, "device/sdk"), "-I", join(REPO, "device/runtime/common"), "-I", join(REPO, "device/lib/ui"),
    "-I", join(REPO, "device/core/link"), "-o", bin, join(REPO, "device/core/settings/settings.c"),
    join(REPO, "device/core/link/pairing.c"), join(REPO, "device/core/link/netstate.c"), join(REPO, "device/core/link/crypto.c"), join(REPO, "device/lib/ui/ui.c"),
    join(REPO, "device/lib/ui/draw.c"), join(REPO, "device/runtime/common/tgc.c"), "-lm", "-lpthread"], { stdio: "inherit" });
}

const mods = [
  validateManifest({
    schema: 2, id: "background", name: "Background", version: "3", summary: "s", build: { preload: { src: ["b.c"] } },
    config: {
      picture: { type: "enum", label: "Background", default: "tinkerglass", options: ["tinkerglass", "Aurora", "Stars"] },
      screensaver: { type: "enum", label: "Screensaver", default: "DJI pictures", options: ["DJI pictures", "Background", "My picture"], live: true },
      clock: { type: "bool", label: "Clock", default: false, live: true },
      style: { type: "enum", label: "Style", default: "a", options: ["a", "b", "c", "d", "e", "f", "g"], live: true },
    },
  }),
  validateManifest({
    schema: 2, id: "level", name: "Level", version: "1", summary: "s", build: { preload: { src: ["l.c"] } },
    config: { volume: { type: "int", label: "Volume", default: 40, min: 10, max: 200, step: 5, unit: "%", live: true } },
  }),
].map((manifest) => ({ manifest, files: [] }) as BundleMod);

/** The console's goggles: a root, the fake sendevent, the console started by `launch`. */
export class Rig {
  readonly root: string;
  readonly fifo: string;
  readonly bin: string;
  readonly exe: string;
  app: ChildProcess | null = null;

  constructor(tmp: string, exe: string) {
    this.exe = exe;
    this.root = mkdtempSync(join(tmp, "root-"));
    this.fifo = join(this.root, "keys");
    this.bin = join(this.root, "bin");
    const ver = join(this.root, "vendor/tinkerglass/v1");
    mkdirSync(ver, { recursive: true });
    symlinkSync("v1", join(this.root, "vendor/tinkerglass/current"));
    writeFileSync(join(ver, "settings"), settingsText(mods));
    writeFileSync(join(ver, "menu"), menuText(mods));
    for (const d of ["config", "run/display", "log"]) mkdirSync(join(this.root, "data/tinkerglass", d), { recursive: true });
    mkdirSync(this.bin);
    execFileSync("mkfifo", [this.fifo]);
    // sendevent <node> <type> <code> <value>: a key's name on the console's stdin when the app would
    // see it (press; Back on release), as tg_ui reads the input devices
    const cases = Object.entries(device.keys).map(([name, k]) =>
      `  */${k.dev}:${k.code}:${name === "BACK" ? 0 : 1}) echo ${name} >> ${this.fifo}; echo ${name} >> ${this.root}/sent;;`).join("\n");
    writeFileSync(join(this.bin, "sendevent"), `#!/bin/sh\ncase "$1:$3:$4" in\n${cases}\nesac\n`);
    chmodSync(join(this.bin, "sendevent"), 0o755);
  }

  /** the next shell command matching it runs, then its answer is lost (USB re-enumerated); before: it
   *  does not run; cut: half the output arrives, without an exit code */
  lose: { match: RegExp; before?: boolean; cut?: boolean } | null = null;
  reconnects = 0;

  readonly dev: Device = {
    label: "rig",
    reconnect: async () => { this.reconnects++; },
    sh: async (cmd: string) => {
      const lose = this.lose && this.lose.match.test(cmd) ? this.lose : null;
      if (lose) this.lose = null;
      if (lose?.before) throw new Error("adb: device offline");
      const r = await this.exec(cmd);
      if (lose?.cut) return { out: r.out.slice(0, r.out.length >> 1), code: -1 };
      if (lose) throw new Error("adb: device offline");
      return r;
    },
    push: async () => {}, pull: async () => new Uint8Array(),
  };

  private async exec(cmd: string) {
    const mapped = cmd.replace(/(^|[\s'"=(;])\/(vendor|data)(?=\/)/g, `$1${this.root}/$2`);
    const r = spawnSync("sh", ["-c", mapped], { encoding: "utf8", env: { ...process.env, PATH: `${this.bin}:${process.env.PATH}` } });
      return { out: r.stdout + r.stderr, code: r.status ?? -1 };
  }

  readonly transport: UiTransport = {
    ...deviceTransport(this.dev),
    launch: async () => {
      const stdin = openSync(this.fifo, "r+");
      this.app = spawn(this.exe, [], {
        stdio: [stdin, "ignore", "inherit"],
        env: { ...process.env, TG_ROOT: this.root, TG_UI_KEYS: "-", TG_UI_FONTS: join(REPO, "device/lib/ui/font") },
      });
    },
  };

  keys(): string[] { return existsSync(join(this.root, "sent")) ? readFileSync(join(this.root, "sent"), "utf8").trim().split("\n") : []; }
  conf(id: string) { const p = join(this.root, `data/tinkerglass/config/${id}.conf`); return existsSync(p) ? readFileSync(p, "utf8") : ""; }
  run(file: string) { return join(this.root, "data/tinkerglass/run", file); }

  async stop() {
    if (this.app && this.app.exitCode === null) {
      const done = new Promise((r) => this.app!.once("exit", r));
      this.app.kill("SIGTERM");
      await done;
    }
  }
}

export async function withRig(tmp: string, bin: string, fn: (rig: Rig, d: UiDriver) => Promise<void>, allow: string[] = []) {
  const rig = new Rig(tmp, bin);
  try { await fn(rig, new UiDriver(rig.transport, { allow })); } finally { await rig.stop(); }
}
