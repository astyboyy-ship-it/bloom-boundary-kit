import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

/**
 * Zero network, held two ways. At run time the kit arms traps before loading any engine and the report counts the
 * attempts (the end-to-end test asserts zero). Here, by reading the source: the kit itself, and Bloom Gate, which
 * runs as a child process outside the traps, name no network module and no network global.
 */
const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GATE = process.env.BLOOM_GATE_DIR ?? join(KIT, "..", "bloom-gate");
const NET_MODULE = /(?:from\s+|require\(\s*|import\(\s*)["'](?:node:)?(?:net|http|https|http2|dns|tls|dgram)["']/;
const NET_GLOBAL = /\b(?:fetch|WebSocket|XMLHttpRequest)\s*\(/;

const sources = (dir: string, ext: RegExp): string[] =>
  readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? sources(p, ext) : ext.test(n) ? [p] : [];
  });
const code = (f: string) => readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`\\])\/\/.*$/gm, "$1");

test("the kit's own code names no network module or global, except the traps that block them", () => {
  for (const f of [...sources(join(KIT, "src"), /\.ts$/), ...sources(join(KIT, "bin"), /\.mjs$/)]) {
    const rel = relative(KIT, f).replace(/\\/g, "/");
    if (rel === "src/net-guard.ts") continue;
    assert.doesNotMatch(code(f), NET_MODULE, rel);
    assert.doesNotMatch(code(f), NET_GLOBAL, rel);
  }
});

test("the posture commands never read the process environment, and read only two named, non-secret variables", () => {
  const files = sources(join(KIT, "src", "posture"), /\.ts$/);
  assert.ok(files.length >= 10, "found the posture sources");
  const names = new Set<string>();
  for (const f of files) {
    const src = code(f);
    assert.doesNotMatch(src, /process\.env/, relative(KIT, f));
    for (const m of src.matchAll(/\benv\.([A-Z_][A-Z0-9_]*)/g)) names.add(m[1]);
  }
  assert.deepEqual([...names].sort(), ["APPDATA", "BLOOM_BOUNDARY_HOME"]);
});

test("Bloom Gate, which runs outside the traps as a child process, names no network module or global", () => {
  const files = [...sources(join(GATE, "src"), /\.js$/), ...sources(join(GATE, "bin"), /\.js$/)];
  assert.ok(files.length > 5, `found Bloom Gate's sources at ${GATE}`);
  for (const f of files) {
    assert.doesNotMatch(code(f), NET_MODULE, f);
    assert.doesNotMatch(code(f), NET_GLOBAL, f);
  }
});
