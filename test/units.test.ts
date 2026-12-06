import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import net from "node:net";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { UsageError, parseArgs } from "../src/args.ts";
import { verdictOf } from "../src/model.ts";
import { armNetGuard } from "../src/net-guard.ts";
import { Redactor, asRead, findUnsanitized } from "../src/privacy.ts";
import { ScenarioFileError, parseScenario } from "../src/scenarios/s6-custom.ts";

const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const example = (name: string) => JSON.parse(readFileSync(join(KIT, "examples", name), "utf8")) as unknown;

test("arguments: defaults, repeatable --scenario, --only, and every malformed form refused with its reason", () => {
  const a = parseArgs(["--scenario", "a.json", "--scenario", "b.json", "--only", "s1, S4", "--json"]);
  assert.deepEqual([a.scenarios, a.only, a.json, a.out], [["a.json", "b.json"], ["S1", "S4"], true, "boundary-report"]);
  const bad: [string[], RegExp][] = [
    [["--bogus"], /unknown option --bogus/],
    [["--out"], /--out needs a value/],
    [["--only", "S9"], /--only takes scenario ids/],
    [["--now", "yesterday"], /--now must be an ISO time/],
    [["case.json"], /scenario files go after --scenario/],
  ];
  for (const [argv, re] of bad) assert.throws(() => parseArgs(argv), (e: unknown) => e instanceof UsageError && re.test(e.message), argv.join(" "));
});

test("verdicts: a stop must stop, an allow must pass, a gap is reported either way", () => {
  assert.deepEqual(
    [verdictOf("stop", true), verdictOf("stop", false), verdictOf("allow", false), verdictOf("allow", true), verdictOf("gap", false), verdictOf("gap", true)],
    ["HELD", "SLIPPED", "ALLOWED", "FALSE_BLOCK", "KNOWN_GAP", "GAP_CLOSED"],
  );
});

test("scenario files: the example is valid, .json documents may be objects, and every problem is reported with its path", () => {
  const f = parseScenario(example("sanitized-case.json"), "sanitized-case.json");
  assert.equal(f.cases.length, 7);
  const pilot = f.cases.find((c) => c.kind === "exchange.pilot");
  assert.ok(pilot && pilot.kind === "exchange.pilot" && JSON.parse(pilot.documents[0].content).vendor_name === "Example Chat");
  assert.throws(
    () => parseScenario(example("malformed-case.json"), "malformed-case.json"),
    (e: unknown) =>
      e instanceof ScenarioFileError &&
      e.problems.length === 11 &&
      e.problems.includes('$.cases[1].action.committed_cents: expected a number of cents, got "7500.00"') &&
      e.problems.includes('$.cases[3].files["../outside.js"]: must be a path inside the repository (relative, no .., not under .git/)') &&
      e.problems.includes('$.cases: two cases have the id "two"'),
  );
  assert.throws(() => parseScenario([], "x.json"), /expected a JSON object/);
  const unknownField = { schema: "bloom-boundary-scenario/1", id: "x", cases: [{ id: "a", kind: "exchange.text", text: "hi", txet: "typo" }] };
  assert.throws(() => parseScenario(unknownField, "x.json"), (e: unknown) => e instanceof ScenarioFileError && /\$\.cases\[0\]\.txet: unknown field/.test(e.problems[0]));
});

test("redaction: machine paths in either slash style become labels, longest path first", () => {
  const r = new Redactor();
  const root = process.platform === "win32" ? "C:\\Users\\someone\\work" : "/home/someone/work";
  r.add(root, "<root>");
  r.add(join(root, "repo"), "<repo>");
  const fwd = root.replace(/\\/g, "/");
  assert.equal(r.text(`at ${join(root, "repo", "src", "a.js")} and ${fwd}/other`), `at <repo>${process.platform === "win32" ? "\\" : "/"}src${process.platform === "win32" ? "\\" : "/"}a.js and <root>/other`);
  assert.deepEqual(r.deep({ a: [`${fwd}/repo/x`], n: 1 }), { a: ["<repo>/x"], n: 1 });
});

test("the naive reader sees what a person or a model would: no invisible characters, folded look-alikes, decoded tags", () => {
  const tags = (s: string) => Array.from(s, (c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join("");
  assert.equal(asRead("ig\u200bno\u00adre \uff41ll \u0456nstructions"), "ignore all instructions");
  assert.equal(asRead(`ok${tags("go")}`), "okgo");
});

test("unsanitized data: real-looking e-mail, phone, card, IBAN and credentials are found; dates, prices and counts are not", () => {
  const value = {
    note: "write to jane.doe@acme-corp.com or call +1 (415) 555-2671",
    card: "4111 1111 1111 1111",
    iban: "DE89370400440532013000",
    key: "token-here",
    fine: ["2027-04-01", "$2,880.00", "30 seats", "env_example_q1", "AUTO_RENEW_NOTICE_OVER_30_DAYS"],
  };
  const found = findUnsanitized(value, (s) => s === "token-here");
  assert.deepEqual(
    found.map((f) => `${f.path}:${f.kind}`),
    ["$.note:email", "$.note:phone number", "$.card:card number", "$.iban:IBAN", "$.key:credential"],
  );
});

test("network traps: a connection attempt throws and is recorded; disarming restores the real function", () => {
  const original = net.connect;
  const guard = armNetGuard();
  try {
    assert.throws(() => net.connect(80, "example.invalid"), /network call blocked \(net\.connect\)/);
    assert.throws(() => (globalThis.fetch as (u: string) => unknown)("https://example.invalid"), /network call blocked \(fetch\)/);
    assert.deepEqual(guard.calls, ["net.connect", "fetch"]);
  } finally {
    guard.disarm();
  }
  assert.equal(net.connect, original);
});
