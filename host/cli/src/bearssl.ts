import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, globSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { basename, join } from "node:path";
import { promisify } from "node:util";
import recipe from "../../../device/lib/bearssl/bearssl.json" with { type: "json" };

export interface Toolchain { cc: string; ar: string; args: string[] }
export interface Bearssl { include: string[]; archive: string }

const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const run = promisify(execFile);
// builds share the cache and may run at once (the host tests do): each works under its own names
// and renames what it finished into place
const own = `${process.pid}.tmp`;

export async function bearsslTree(cache: string, log: (s: string) => void): Promise<string> {
  const tarball = join(cache, basename(recipe.url));
  if (!existsSync(tarball) || sha256(readFileSync(tarball)) !== recipe.sha256) {
    log(`  downloading ${recipe.url}`);
    let bytes: Uint8Array;
    try {
      const r = await fetch(recipe.url);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      bytes = new Uint8Array(await r.arrayBuffer());
    } catch (e) {
      throw new Error(`cannot download ${recipe.url} (${(e as Error).message}); to build offline, put that file at ${tarball}`);
    }
    const got = sha256(bytes);
    if (got !== recipe.sha256) throw new Error(`${recipe.url}: sha256 ${got}, expected ${recipe.sha256}`);
    mkdirSync(cache, { recursive: true });
    writeFileSync(`${tarball}.${own}`, bytes);
    renameSync(`${tarball}.${own}`, tarball);
  }
  const tree = join(cache, `${recipe.name}-${recipe.version}`);
  if (!existsSync(join(tree, "inc/bearssl.h"))) {
    const tmp = join(cache, `extract-bearssl.${own}`);
    rmSync(tmp, { recursive: true, force: true });
    mkdirSync(tmp, { recursive: true });
    execFileSync("tar", ["-xzf", tarball, "-C", tmp]);
    try {
      renameSync(join(tmp, `${recipe.name}-${recipe.version}`), tree);
    } catch (e) {
      if (!existsSync(join(tree, "inc/bearssl.h"))) throw e;   // else another build was first
    }
    rmSync(tmp, { recursive: true, force: true });
  }
  return tree;
}

export async function ensureBearssl(cache: string, tc: Toolchain, log: (s: string) => void): Promise<Bearssl> {
  const tree = await bearsslTree(cache, log);
  const flags = [...tc.args, "-O2", "-g0", "-fPIE", "-ffunction-sections", "-fdata-sections", "-fstack-protector-strong", "-w"];
  const key = sha256(JSON.stringify(recipe) + execFileSync(tc.cc, ["--version"]).toString() + flags.join(" ")).slice(0, 16);
  const archive = join(cache, `libbearssl-${key}.a`);
  const include = recipe.include.map((d) => join(tree, d));
  if (existsSync(archive)) return { include, archive };

  log(`  compiling ${recipe.name} ${recipe.version}`);
  const files = recipe.sources.flatMap((g) => globSync(g, { cwd: tree })).sort();
  if (!files.length) throw new Error(`${recipe.name}: no source files in ${tree}`);
  const objs = join(cache, `obj-bearssl-${key}.${own}`);
  rmSync(objs, { recursive: true, force: true });
  mkdirSync(objs, { recursive: true });
  const inc = [...recipe.include, ...recipe.private_include].flatMap((d) => ["-I", join(tree, d)]);
  const out = files.map((s) => join(objs, `${s.replace(/[/.\\]/g, "_")}.o`));
  let next = 0;
  const worker = async () => {
    while (next < files.length) {
      const i = next++;
      try {
        await run(tc.cc, [...flags, ...inc, "-c", join(tree, files[i]), "-o", out[i]]);
      } catch (e) {
        const why = e && typeof e === "object" && "stderr" in e && e.stderr ? String(e.stderr) : String(e);
        throw new Error(`${recipe.name}: ${files[i]} failed:\n${why}`);
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(availableParallelism(), files.length) }, worker));
  execFileSync(tc.ar, ["rcs", `${archive}.${own}`, ...out]);
  renameSync(`${archive}.${own}`, archive);
  rmSync(objs, { recursive: true, force: true });
  return { include, archive };
}
