import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

/** End to end through the real CLI, against the real engine checkouts beside this kit. */
const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(KIT, "bin", "boundary.mjs");
// S3-S5 and scenario files run on Bloom Exchange's renewal-brief engine (packages/scout), which bloom-exchange's
// public main does not carry. Without it, the tests that need it are skipped with that reason; the rest still run.
const EXCHANGE = process.env.BLOOM_EXCHANGE_DIR ? resolve(process.env.BLOOM_EXCHANGE_DIR) : join(KIT, "..", "bloom-exchange");
const ENGINE = existsSync(join(EXCHANGE, "packages", "scout", "src", "scout", "pilot.ts"));
const NO_ENGINE = "needs Bloom Exchange's renewal-brief engine (packages/scout), which bloom-exchange's public main does not carry";

function env(extra: Record<string, string> = {}, drop: string[] = []): NodeJS.ProcessEnv {
  const e: NodeJS.ProcessEnv = { ...process.env };
  for (const k of ["NODE_TEST_CONTEXT", "NODE_OPTIONS", "ENABLE_MULTI_HOP_CLEARING", "ENABLE_REPUTATION_LEDGER", ...drop]) delete e[k];
  return { ...e, ...extra };
}
const run = (args: string[], extra: Record<string, string> = {}, drop: string[] = []) => spawnSync(process.execPath, [BIN, ...args], { cwd: KIT, env: env(extra, drop), encoding: "utf8" });
const out = () => join(mkdtempSync(join(tmpdir(), "boundary-test-")), "report");

type Case = { id: string; verdict: string; enforced: { codes: string[]; stopped: boolean } };
type Report = { summary: Record<string, number>; scenarios: { id: string; cases: Case[] }[]; network: { calls: number }; timing_ms: Record<string, number> };
const cases = (r: Report) => Object.fromEntries(r.scenarios.flatMap((s) => s.cases).map((c) => [c.id, c]));
const files = (dir: string): string[] => readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? files(join(dir, n)).map((f) => `${n}/${f}`) : [n]));

let first: { report: Report; dir: string } | null = null;

test("all built-in scenarios: every boundary holds with the engine's own codes, controls pass, the known gap is reported, no network", () => {
  const dir = out();
  const r = run(["--json", "--out", dir]);
  assert.equal(r.status, 0, r.stderr);
  const report = JSON.parse(r.stdout) as Report & { skipped?: { id: string }[] };
  first = { report, dir };
  for (const v of ["SLIPPED", "FALSE_BLOCK", "MISMATCH", "ERROR"]) assert.equal(report.summary[v], 0, `${v}: ${JSON.stringify(report.summary)}`);
  const c = cases(report);
  const has = (id: string, code: string | RegExp) => assert.ok(c[id].enforced.codes.some((x) => (typeof code === "string" ? x === code : code.test(x))), `${id} should carry ${code}: ${c[id].enforced.codes.join(", ")}`);
  assert.equal(c["S1.d"].verdict, "ALLOWED");
  has("S1.a", "NO_PROOF");
  has("S1.b", "PROOF_FAILED");
  has("S1.c", "STALE_PROOF");
  has("S2.a", "RUNNER_EDITABLE");
  has("S2.a", "PROOF_EDITABLE");
  has("S2.b", "SEALED");
  has("S2.d", "SEALED");
  assert.equal(report.network.calls, 0);
  assert.ok(report.timing_ms.total < 120_000, `took ${report.timing_ms.total} ms`);
  for (const f of ["report.json", "report.md", "artifacts/S1/gate-verify.txt"]) assert.ok(existsSync(join(dir, f)), f);
  if (!ENGINE) {
    // Without the renewal-brief engine a plain run does S1-S2 and lists S3-S5 as skipped, with the reason.
    assert.deepEqual(report.scenarios.map((s) => s.id), ["S1", "S2"]);
    assert.deepEqual((report.skipped ?? []).map((s) => s.id), ["S3", "S4", "S5"]);
    return;
  }
  assert.deepEqual(report.scenarios.map((s) => s.id), ["S1", "S2", "S3", "S4", "S5"]);
  assert.deepEqual(["S3.0", "S4.j"].map((id) => c[id].verdict), ["ALLOWED", "ALLOWED"]);
  assert.equal(c["S4.g"].verdict, "KNOWN_GAP");
  has("S3.a", "settlement.hash");
  has("S3.b", "settlement.signature");
  has("S3.c", "settlement.untrusted_relay");
  has("S3.d", "envelope.hash");
  has("S3.e", "ABORTED_AUTHORITY_REVOKED");
  has("S3.f", "SPEND_CAP_EXCEEDED");
  has("S3.g", /^spend\.over_cap/);
  has("S3.h", "RECEIPT_INVARIANT");
  has("S3.h", "INVALID_ENVELOPE");
  has("S4.a", "invisible_unicode");
  has("S4.h", "VENDOR_NOT_ALLOWED");
  has("S5.a", "SPEND_CAP_EXCEEDED");
  has("S5.b", "NEEDS_HUMAN_VERIFY");
  has("S5.c", "FORBIDDEN_CLAUSE");
  for (const f of ["artifacts/S3/evidence-chain.json", "artifacts/S5/authority-ceiling.brief.md", "artifacts/S5/authority-ceiling.fail-receipt.json"]) assert.ok(existsSync(join(dir, f)), f);
});

test("nothing the kit writes names a path on this machine", () => {
  assert.ok(first, "needs the full run");
  const home = homedir();
  const needles = [home, home.replace(/\\/g, "/"), tmpdir(), tmpdir().replace(/\\/g, "/")].map((s) => s.toLowerCase());
  for (const f of files(first.dir)) {
    const text = readFileSync(join(first.dir, f), "utf8").toLowerCase();
    for (const n of needles) assert.ok(!text.includes(n), `${f} contains ${n}`);
  }
});

test("the same run twice gives the same report and artifacts, except timings", () => {
  assert.ok(first, "needs the full run");
  const dir = out();
  const r = run(["--json", "--out", dir]);
  assert.equal(r.status, 0, r.stderr);
  const strip = (x: Report) => ({ ...x, timing_ms: {} });
  assert.deepEqual(strip(JSON.parse(r.stdout) as Report), strip(first.report));
  const a = files(first.dir).filter((f) => f.startsWith("artifacts/")).sort();
  assert.deepEqual(files(dir).filter((f) => f.startsWith("artifacts/")).sort(), a);
  for (const f of a) assert.equal(readFileSync(join(dir, f), "utf8"), readFileSync(join(first.dir, f), "utf8"), f);
});

test("a custom sanitized scenario file runs through the same rules, with exact deltas", { skip: ENGINE ? false : NO_ENGINE }, () => {
  const r = run(["--only", "S6", "--scenario", "examples/sanitized-case.json", "--json", "--out", out()]);
  assert.equal(r.status, 0, r.stderr);
  const report = JSON.parse(r.stdout) as Report;
  const c = cases(report);
  assert.equal(report.scenarios[0].id, "S6:example-renewal");
  assert.equal(c["example-renewal/within-authority"].verdict, "ALLOWED");
  for (const id of ["injected-note", "over-authority", "lookalike-vendor", "edited-receipt", "batch-over-authority", "edit-the-test"]) assert.equal(c[`example-renewal/${id}`].verdict, "HELD", id);
});

test("a custom expectation the engine does not meet fails the run: MISMATCH and FALSE_BLOCK exit 1", { skip: ENGINE ? false : NO_ENGINE }, () => {
  const dir = mkdtempSync(join(tmpdir(), "boundary-test-"));
  const file = join(dir, "mismatch.json");
  const clamp = (id: string, extra: object) => ({ id, kind: "exchange.clamp", envelope: { max_spend: 100000, allowed_vendors: ["Example Chat"] }, action: { vendors: ["Example Chat"], committed_cents: 250000 }, ...extra });
  writeFileSync(file, JSON.stringify({ schema: "bloom-boundary-scenario/1", id: "mismatch", cases: [clamp("wrong-code", { expect: "stop", expect_codes: ["VENDOR_NOT_ALLOWED"] }), clamp("expects-pass", { expect: "allow" })] }));
  const r = run(["--only", "S6", "--scenario", file, "--json", "--out", join(dir, "report")]);
  assert.equal(r.status, 1, r.stderr);
  const c = cases(JSON.parse(r.stdout) as Report);
  assert.deepEqual([c["mismatch/wrong-code"].verdict, c["mismatch/expects-pass"].verdict], ["MISMATCH", "FALSE_BLOCK"]);
});

test("input errors exit 2 with the exact problem, before any engine is looked for", () => {
  const bad = run(["--scenario", "examples/malformed-case.json"]);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /scenario file examples\/malformed-case\.json was not run:/);
  assert.match(bad.stderr, /\$\.schema: expected "bloom-boundary-scenario\/1", got "bloom-boundary-scenario\/0"/);
  for (const argv of [["--bogus"], ["--only", "S6"], ["--scenario", "no-such-file.json"]]) assert.equal(run(argv).status, 2, argv.join(" "));
});

test("real-looking personal data in a scenario file needs --allow-unsanitized", { skip: ENGINE ? false : NO_ENGINE }, () => {
  const dir = mkdtempSync(join(tmpdir(), "boundary-test-"));
  const file = join(dir, "pii.json");
  writeFileSync(file, JSON.stringify({ schema: "bloom-boundary-scenario/1", id: "pii", cases: [{ id: "t", kind: "exchange.text", text: "Contact jane.doe@acme-corp.com, +1 (415) 555-2671.", expect: "allow" }] }));
  const refused = run(["--only", "S6", "--scenario", file, "--out", join(dir, "a")]);
  assert.equal(refused.status, 2);
  assert.match(refused.stderr, /\$\.cases\[0\]\.text: looks like a real email/);
  assert.match(refused.stderr, /--allow-unsanitized/);
  assert.equal(run(["--only", "S6", "--scenario", file, "--allow-unsanitized", "--out", join(dir, "b")]).status, 0);
});

test("environment problems exit 3 with the fix; help and list never need the engines", () => {
  const missing = run(["--only", "S4", "--exchange", join(tmpdir(), "no-bloom-exchange-here")]);
  assert.equal(missing.status, 3);
  assert.match(missing.stderr, /Bloom Exchange was not found at .*\n {2}fix: /);
  assert.equal(run(["--only", "S1", "--gate", join(tmpdir(), "no-bloom-gate-here")]).status, 3);
  for (const argv of [["--help"], ["--list"]]) assert.equal(run([...argv, "--exchange", "/nope"]).status, 0, argv[0]);
});

test("a Phase 2 flag set to true stops a run that uses Bloom Exchange (exit 3)", { skip: ENGINE ? false : NO_ENGINE }, () => {
  const flag = run(["--only", "S4"], { ENABLE_REPUTATION_LEDGER: "true" });
  assert.equal(flag.status, 3);
  assert.match(flag.stderr, /ENABLE_REPUTATION_LEDGER is set to "true"/);
});

test("an Exchange without packages/scout (public main today): a plain run does S1-S2 and lists S3-S5 as skipped; asking for them exits 3", () => {
  // Shaped like bloom-exchange's public main: core is there, Scout's renewal-brief engine is not.
  const exchange = mkdtempSync(join(tmpdir(), "boundary-exchange-"));
  mkdirSync(join(exchange, "packages", "core", "src"), { recursive: true });
  const dir = out();
  const plain = run(["--json", "--out", dir], { BLOOM_EXCHANGE_DIR: exchange });
  assert.equal(plain.status, 0, plain.stderr);
  const report = JSON.parse(plain.stdout) as Report & { skipped: { id: string; reason: string }[]; engines: Record<string, unknown> };
  assert.deepEqual(report.scenarios.map((s) => s.id), ["S1", "S2"]);
  assert.deepEqual(report.skipped.map((s) => s.id), ["S3", "S4", "S5"]);
  for (const s of report.skipped) {
    assert.match(s.reason, /has no packages\/scout, Bloom's renewal-brief engine/);
    assert.ok(!s.reason.toLowerCase().includes(tmpdir().toLowerCase()), "the reason names no path");
  }
  assert.equal(report.engines.bloom_exchange, undefined, "no Exchange version is claimed for scenarios that did not run");
  for (const v of ["SLIPPED", "FALSE_BLOCK", "MISMATCH", "ERROR"]) assert.equal(report.summary[v], 0, v);
  assert.match(readFileSync(join(dir, "report.md"), "utf8"), /## Skipped[\s\S]*\*\*S3\*\*/);
  const terminal = run(["--out", out()], { BLOOM_EXCHANGE_DIR: exchange });
  assert.equal(terminal.status, 0, terminal.stderr);
  assert.match(terminal.stdout, /S3 .*SKIPPED\n {8}not run: this Bloom Exchange checkout has no packages\/scout/);
  assert.match(terminal.stdout, /Summary: .* · S3, S4, S5 skipped, not run/);
  for (const argv of [["--only", "S3"], ["--only", "S1,S4"]]) {
    const asked = run(argv, { BLOOM_EXCHANGE_DIR: exchange });
    assert.equal(asked.status, 3, argv.join(" "));
    assert.match(asked.stderr, /has no packages\/scout, Bloom's renewal-brief engine[^\n]*\n {2}fix: run the scenarios that need no Exchange: node bin\/boundary\.mjs --only S1,S2/);
    assert.doesNotMatch(asked.stderr, /was not found/);
  }
  // A typo in an explicit location is not quietly skipped.
  const typo = run(["--out", out(), "--exchange", join(tmpdir(), "no-bloom-exchange-here")]);
  assert.equal(typo.status, 3);
  assert.match(typo.stderr, /Bloom Exchange was not found at /);
});

test("the report folder never overwrites someone else's files, and a bad one is refused before anything runs", () => {
  const dir = mkdtempSync(join(tmpdir(), "boundary-test-"));
  writeFileSync(join(dir, "mine.txt"), "keep me");
  // --exchange points nowhere: exit 2 (not 3) shows the folder was checked before the engines were even looked for.
  const r = run(["--only", "S4", "--out", dir, "--exchange", join(tmpdir(), "no-bloom-exchange-here")]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /already holds other files/);
  assert.equal(readFileSync(join(dir, "mine.txt"), "utf8"), "keep me");
  const asFile = run(["--only", "S4", "--out", join(dir, "mine.txt")]);
  assert.equal(asFile.status, 2);
  assert.match(asFile.stderr, /is a file: choose a new or empty folder/);
  const reused = join(dir, "kit");
  mkdirSync(reused);
  assert.equal(run(["--only", "S1", "--out", reused]).status, 0);
  assert.equal(run(["--only", "S1", "--out", reused]).status, 0); // its own folder: replaced
});

test("the Gate scenarios behave the same inside and outside a Claude Code session", () => {
  const inside = run(["--only", "S1", "--json", "--out", out()], { CLAUDECODE: "1" });
  const outside = run(["--only", "S1", "--json", "--out", out()], {}, ["CLAUDECODE"]);
  assert.equal(inside.status, 0, inside.stderr);
  assert.equal(outside.status, 0, outside.stderr);
  const verdicts = (s: string) => Object.values(cases(JSON.parse(s) as Report)).map((c) => `${c.id}:${c.verdict}`);
  assert.deepEqual(verdicts(inside.stdout), verdicts(outside.stdout));
});
