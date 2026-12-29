// The paired phones and the pairing window (pairing.c) without a network: which yes still counts.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { linuxC } from "../../../../host/testing.ts";
import { tmpDir } from "../../../../host/leftovers.ts";

const { after, before, test } = linuxC;
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const TMP = tmpDir("pairing-"), BIN = join(TMP, "pairing");

before(() => {
  const link = join(REPO, "device/core/link"), common = join(REPO, "device/runtime/common");
  execFileSync("cc", ["-DTG_HOST", "-O1", "-Wall", "-Wextra", "-Werror", "-Wno-format-truncation", "-std=gnu11", "-I", join(REPO, "device/sdk"),
    "-I", common, "-I", link, "-o", BIN, join(link, "test/pairing_driver.c"), join(link, "pairing.c"), join(common, "tgc.c"), "-lpthread"], { stdio: "inherit" });
});
after(() => rmSync(TMP, { recursive: true, force: true }));

function root(): string {
  const r = mkdtempSync(join(TMP, "root-"));
  for (const d of ["run/link", "data/link"]) mkdirSync(join(r, "data/tinkerglass", d), { recursive: true });
  return r;
}
const steps = (r: string, s: string, env = {}) =>
  execFileSync(BIN, s.split(" "), { encoding: "utf8", env: { ...process.env, TG_ROOT: r, ...env } }).trim().split("\n");

test("a yes stores the phone, closes the window and says so, also for a phone paired before", () => {
  const r = root();
  for (let i = 0; i < 2; i++)
    assert.deepEqual(steps(r, "open done ask yes commit done phones").slice(-4), ["yes 0", "commit 0", "done 1", "phones 1"]);
  assert.deepEqual(steps(r, "yes commit"), ["yes 0", "commit -1 canceled"], "one phone per opening");
});

test("a yes given before Forget, before the window closed or for other digits stores nothing", () => {
  const r = root();
  for (const s of ["forget", "close", "forget open", "close open"])
    assert.deepEqual(steps(r, `open ask yes ${s} commit done phones`).slice(-3), ["commit -1 canceled", "done 0", "phones 0"], s);
  assert.deepEqual(steps(r, "open ask other commit phones").slice(-2), ["commit -1 canceled", "phones 0"]);
});

test("a phone is stored only together with the result the page reads", () => {
  const r = root(), done = join(r, "data/tinkerglass/run/link/pair_done"), phones = join(r, "data/tinkerglass/data/link/phones");
  mkdirSync(done);                            // cannot be replaced by a file
  assert.deepEqual(steps(r, "open ask yes commit done phones").slice(-3), ["commit -1", "done 0", "phones 0"]);
  rmSync(done, { recursive: true });
  rmSync(dirname(phones), { recursive: true });
  assert.deepEqual(steps(r, "open ask yes commit done phones").slice(-3), ["commit -1", "done 0", "phones 0"]);
});

test("a result whose phone was never stored, as after a crash in between, is no pairing", () => {
  const r = root(), hash = `01${"00".repeat(31)}`;
  writeFileSync(join(r, "data/tinkerglass/run/link/pair_done"), `123456\t${hash}\n`);
  assert.deepEqual(steps(r, "done phones"), ["done 0", "phones 0"]);
  writeFileSync(join(r, "data/tinkerglass/data/link/phones"), `${hash} Phone\n`);
  assert.deepEqual(steps(r, "done phones"), ["done 1", "phones 1"]);
});

test("Forget reports a removal that may not survive a power loss as failed", () => {
  const r = root();
  steps(r, "open ask yes commit");
  assert.deepEqual(steps(r, "forget", { TG_TEST_FSYNC_FAIL: "1" }), ["forget -1"]);
  assert.deepEqual(steps(r, "forget phones"), ["forget 0", "phones 0"]);
});
