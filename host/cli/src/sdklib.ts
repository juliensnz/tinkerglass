// SDK libraries that are not in git (device/lib/<name>/<name>.json: libwebsockets, boringssl): a pinned release,
// downloaded, checked and compiled once per toolchain into out/cache. Neither needs CMake, only a C and C++ compiler.
import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { allSettledOrThrow } from "./objcache.ts";

export interface Toolchain { cc: string; ar: string; args: string[] }
/** What a program needs: include directories, and archives in link order. */
export interface SdkLib { include: string[]; archives: string[] }

interface Group { sources: string[]; include: string[]; defines: string[] }
interface Recipe {
  name: string; version: string; url: string; sha256: string;
  dir: string;                              // the release's top directory
  extract: string[];                        // what is needed of it
  needs?: string[];                         // libraries it is compiled against
  include: string[];                        // for its users
  defines: string[];
  groups: Group[];
}

const LIB = resolve(dirname(fileURLToPath(import.meta.url)), "../../../device/lib");
const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const run = promisify(execFile);
// builds share the cache and may run at once (the host tests do): each works under its own names
// and renames what it finished into place
const own = `${process.pid}.tmp`;

async function sourceTree(r: Recipe, cache: string, downloads: string, log: (s: string) => void): Promise<string> {
  const tree = join(cache, `${r.dir}-${r.sha256.slice(0, 8)}`);
  if (existsSync(tree)) return tree;
  mkdirSync(cache, { recursive: true });
  mkdirSync(downloads, { recursive: true });
  const tarball = join(downloads, `${r.name}-${basename(r.url)}`);
  if (!existsSync(tarball) || sha256(readFileSync(tarball)) !== r.sha256) {
    log(`  downloading ${r.url}`);
    let bytes: Uint8Array;
    try {
      const answer = await fetch(r.url);
      if (!answer.ok) throw new Error(`HTTP ${answer.status}`);
      bytes = new Uint8Array(await answer.arrayBuffer());
    } catch (e) {
      throw new Error(`cannot download ${r.url} (${(e as Error).message}); to build offline, put that file at ${tarball}`);
    }
    const got = sha256(bytes);
    if (got !== r.sha256) throw new Error(`${r.url}: sha256 ${got}, expected ${r.sha256}`);
    writeFileSync(`${tarball}.${own}`, bytes);
    renameSync(`${tarball}.${own}`, tarball);
  }
  const tmp = join(cache, `extract-${r.name}.${own}`);
  rmSync(tmp, { recursive: true, force: true });
  mkdirSync(tmp, { recursive: true });
  // relative names: GNU tar takes a drive letter for a host
  execFileSync("tar", ["-xzf", relative(cache, tarball), "-C", basename(tmp), ...r.extract.map((p) => `${r.dir}/${p}`)], { cwd: cache });
  try {
    renameSync(join(tmp, r.dir), tree);
  } catch (e) {
    if (!existsSync(tree)) throw e;         // else another build was first
  }
  rmSync(tmp, { recursive: true, force: true });
  return tree;
}

const pending = new Map<string, Promise<SdkLib>>();

/** Builds the library `name` and what it needs, or takes them from the cache. `downloads` keeps the release
 *  archives, whose checksum is looked at each time: a build without a cache can share those. */
export function ensureSdkLib(name: string, cache: string, tc: Toolchain, log: (s: string) => void, downloads = cache): Promise<SdkLib> {
  // builds in one process share the work, and so never the temporary names above
  const key = JSON.stringify([name, cache, tc]);
  let p = pending.get(key);
  if (!p) pending.set(key, p = make(name, cache, tc, log, downloads).finally(() => pending.delete(key)));
  return p;
}

async function make(name: string, cache: string, tc: Toolchain, log: (s: string) => void, downloads: string): Promise<SdkLib> {
  const r = JSON.parse(readFileSync(join(LIB, name, `${name}.json`), "utf8")) as Recipe;
  const needs: SdkLib[] = [];
  for (const n of r.needs ?? []) needs.push(await ensureSdkLib(n, cache, tc, log, downloads));
  const tree = await sourceTree(r, cache, downloads, log);
  // headers its configure step would have written
  const config = existsSync(join(LIB, name, "include")) ? [join(LIB, name, "include")] : [];
  const include = [...config, ...r.include.map((d) => join(tree, d))];
  const result = (archive: string): SdkLib => ({
    include: [...include, ...needs.flatMap((n) => n.include)], archives: [archive, ...needs.flatMap((n) => n.archives)],
  });

  const flags = [...tc.args, "-O2", "-g0", "-fPIE", "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections", "-fstack-protector-strong",
    "-fno-strict-overflow", "-D_FORTIFY_SOURCE=2", "-w", ...r.defines.map((d) => `-D${d}`)];
  const headers = config.flatMap((d) => readdirSync(d).sort().map((f) => sha256(readFileSync(join(d, f)))));
  const key = sha256([JSON.stringify(r), execFileSync(tc.cc, ["--version"]).toString(), flags.join(" "), ...headers, ...needs.flatMap((n) => n.archives.map((a) => basename(a)))].join("\n")).slice(0, 16);
  const archive = join(cache, `lib${name}-${key}.a`);
  if (existsSync(archive)) return result(archive);

  log(`  compiling ${name} ${r.version}`);
  const objs = join(cache, `obj-${name}-${key}.${own}`);
  rmSync(objs, { recursive: true, force: true });
  mkdirSync(objs, { recursive: true });
  const jobs = r.groups.flatMap((g) => {
    const dirs = [...config, ...g.include.map((d) => join(tree, d)), ...needs.flatMap((n) => n.include)];
    const args = [...flags, ...g.defines.map((d) => `-D${d}`), ...dirs.flatMap((d) => ["-I", d])];
    const std = (s: string) => (s.endsWith(".c") ? ["-std=gnu11"] : s.endsWith(".cc") ? ["-std=c++17", "-fno-exceptions", "-fno-rtti"] : []);
    return g.sources.map((s) => ({ source: s, args: [...std(s), ...args], object: `${s.replace(/[/.\\]/g, "_")}.o` }));
  });
  let next = 0;
  const worker = async () => {
    while (next < jobs.length) {
      const j = jobs[next++];
      try {
        await run(tc.cc, [...j.args, "-c", join(tree, j.source), "-o", join(objs, j.object)]);
      } catch (e) {
        next = jobs.length;
        const why = e && typeof e === "object" && "stderr" in e && e.stderr ? String(e.stderr) : String(e);
        throw new Error(`${name}: ${j.source} failed:\n${why}`);
      }
    }
  };
  await allSettledOrThrow(Array.from({ length: Math.min(availableParallelism(), jobs.length) }, worker));
  // relative names: the whole list has to fit a Windows command line
  execFileSync(tc.ar, ["rcs", "lib.a", ...jobs.map((j) => j.object)], { cwd: objs });
  renameSync(join(objs, "lib.a"), archive);
  rmSync(objs, { recursive: true, force: true });
  return result(archive);
}
