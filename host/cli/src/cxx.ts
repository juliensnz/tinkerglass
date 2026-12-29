import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let have: boolean | undefined;

/** Whether `cc` compiles and links C++ (BoringSSL, sdklib.ts): a gcc without g++ answers --version all the same. */
export function haveCxx(): boolean {
  if (have !== undefined) return have;
  const dir = mkdtempSync(join(tmpdir(), "tg-cxx-"));
  try {
    const src = join(dir, "t.cc");
    writeFileSync(src, "#include <memory>\nint main() { return *std::make_unique<int>(0); }\n");
    return have = spawnSync("cc", ["-std=c++17", src, "-o", join(dir, "t"), "-lstdc++"], { stdio: "ignore" }).status === 0;
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
