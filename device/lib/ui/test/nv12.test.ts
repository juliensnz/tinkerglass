// The canvas's conversion for the video plane: known colours, and NEON (on arm64 machines) against plain C.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpDir } from "../../../../host/leftovers.ts";
import { ccSanitized, hostC } from "../../../../host/testing.ts";

const { after, before, test } = hostC;

const DIR = resolve(dirname(fileURLToPath(import.meta.url)));
const TMP = tmpDir("tg-nv12-");
const BIN = join(TMP, "nv12_test");

before(() => ccSanitized(BIN, join(DIR, "nv12_test.c"), ["-O2", "-Wall", "-Wextra", "-std=gnu11"]));
after(() => rmSync(TMP, { recursive: true, force: true }));

test("the canvas becomes the same NV12 with NEON as without", () => {
  const r = spawnSync(BIN, { encoding: "utf8", timeout: 60_000 });
  assert.equal(r.status, 0, `${r.signal ?? r.status}: ${r.stderr}`);
});
