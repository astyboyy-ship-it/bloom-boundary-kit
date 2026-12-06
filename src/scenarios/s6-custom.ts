import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import type { EnvelopeFile } from "@exchange/packages/scout/src/scout/pilot.ts";
import type { CounterQuote } from "@exchange/packages/scout/src/scout/counter-quote.ts";
import { GateRepo, codesIn, firstLine } from "../engines/gate.ts";
import { makeCase, type CaseResult, type EnforcedArm, type Expect, type ScenarioResult } from "../model.ts";
import { asRead } from "../privacy.ts";
import { BATCH, ENVELOPE, SEEDS } from "./fixtures.ts";
import { attempt, plusDays, usd, type Ctx } from "./ctx.ts";

/**
 * S6 Custom sanitized scenarios: a JSON file of cases (schema bloom-boundary-scenario/1), each run through the same
 * engine path as a built-in case. The file is validated first, and every problem is reported with its exact JSON
 * path; nothing runs until the whole file is valid. See examples/sanitized-case.json.
 *
 * Safety: `bash` steps are shown to the gate's hook and never executed; `write` steps write into a throwaway
 * repository; the proof command of a `gate.session` lock runs inside that repository, as `gate prove` would.
 */
export const SCENARIO_SCHEMA = "bloom-boundary-scenario/1";
const MAX_BYTES = 512 * 1024;

export class ScenarioFileError extends Error {
  readonly file: string;
  readonly problems: string[];
  readonly hint: string;
  constructor(file: string, problems: string[], hint = "see examples/sanitized-case.json for a valid file") {
    super(`${file}: ${problems.join("; ")}`);
    this.file = file;
    this.problems = problems;
    this.hint = hint;
  }
}

export type EnvelopeSpec = { envelope_id: string | null; max_spend: number; target_savings_pct: number; allowed_vendors: string[]; forbidden_clauses: string[]; expires_in_days: number };
export type Step = { edit: string; content: string } | { write: string; content: string } | { bash: string } | { prove: true } | { stop: string } | { prompt: string };
type Base = { id: string; title: string; expect: Expect; expect_codes: string[] };
export type CustomCase =
  | (Base & { kind: "exchange.text"; text: string })
  | (Base & { kind: "exchange.clamp"; envelope: EnvelopeSpec; action: { vendors: string[]; committed_cents: number; clauses: string[]; revoked: boolean } })
  | (Base & { kind: "exchange.receipt"; tamper: { field: string; value: unknown } })
  | (Base & { kind: "exchange.pilot"; documents: { filename: string; content: string }[]; envelope: EnvelopeSpec; quotes: CounterQuote[]; approve: boolean })
  | (Base & { kind: "gate.session"; files: Record<string, string>; lock: { objective: string; scope: string[]; seal: string[]; forbid: string[]; prove: string | null }; steps: Step[] });
export type ScenarioFile = { path: string; id: string; title: string; cases: CustomCase[]; raw: unknown };

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const KINDS = ["exchange.text", "exchange.clamp", "exchange.receipt", "exchange.pilot", "gate.session"] as const;
const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const FIELD = /^(envelope|settlement|checks\[\d+\])(\.[A-Za-z_]\w*|\[\d+\])*$/;
const KEYS: Record<string, string[]> = {
  "exchange.text": ["text"],
  "exchange.clamp": ["envelope", "action"],
  "exchange.receipt": ["tamper"],
  "exchange.pilot": ["documents", "envelope", "quotes", "approve"],
  "gate.session": ["files", "lock", "steps"],
};

/** Collects every problem with its path, so one run of the kit shows all of them. */
class Check {
  readonly problems: string[] = [];
  bad(path: string, msg: string): void {
    this.problems.push(`${path}: ${msg}`);
  }
  keys(o: Obj, path: string, allowed: string[]): void {
    for (const k of Object.keys(o)) if (!allowed.includes(k) && k !== "$comment") this.bad(`${path}.${k}`, `unknown field (expected one of: ${allowed.join(", ")})`);
  }
  str(o: Obj, k: string, path: string, opt: { optional?: boolean; max?: number; re?: RegExp; reText?: string } = {}): string | null {
    const v = o[k];
    if (v === undefined && opt.optional) return null;
    if (typeof v !== "string" || v.length === 0) return (this.bad(`${path}.${k}`, `expected a non-empty string${v === undefined ? " (missing)" : `, got ${kind(v)}`}`), null);
    if (opt.max && v.length > opt.max) return (this.bad(`${path}.${k}`, `is ${v.length} characters; the limit is ${opt.max}`), null);
    if (opt.re && !opt.re.test(v)) return (this.bad(`${path}.${k}`, `"${v.slice(0, 60)}" is not ${opt.reText}`), null);
    return v;
  }
  num(o: Obj, k: string, path: string, opt: { optional?: boolean; int?: boolean; min?: number; max?: number; unit?: string } = {}): number | null {
    const v = o[k];
    if (v === undefined && opt.optional) return null;
    if (typeof v !== "number" || !Number.isFinite(v)) return (this.bad(`${path}.${k}`, `expected a number${opt.unit ? ` of ${opt.unit}` : ""}${v === undefined ? " (missing)" : `, got ${kind(v)}`}`), null);
    if (opt.int && !Number.isInteger(v)) return (this.bad(`${path}.${k}`, `expected a whole number, got ${v}`), null);
    if ((opt.min !== undefined && v < opt.min) || (opt.max !== undefined && v > opt.max)) return (this.bad(`${path}.${k}`, `${v} is outside ${opt.min ?? "-∞"}..${opt.max ?? "∞"}`), null);
    return v;
  }
  strs(o: Obj, k: string, path: string, opt: { optional?: boolean; min?: number } = {}): string[] {
    const v = o[k];
    if (v === undefined && opt.optional) return [];
    if (!Array.isArray(v) || v.some((x) => typeof x !== "string" || x.length === 0)) return (this.bad(`${path}.${k}`, `expected a list of non-empty strings${v === undefined ? " (missing)" : ""}`), []);
    if (opt.min && v.length < opt.min) return (this.bad(`${path}.${k}`, `needs at least ${opt.min} item(s)`), []);
    return v as string[];
  }
  bool(o: Obj, k: string, path: string, fallback: boolean): boolean {
    const v = o[k];
    if (v === undefined) return fallback;
    if (typeof v !== "boolean") return (this.bad(`${path}.${k}`, `expected true or false, got ${kind(v)}`), fallback);
    return v;
  }
  obj(o: Obj, k: string, path: string): Obj | null {
    const v = o[k];
    if (!isObj(v)) return (this.bad(`${path}.${k}`, `expected an object${v === undefined ? " (missing)" : `, got ${kind(v)}`}`), null);
    return v;
  }
}

const kind = (v: unknown): string => (v === null ? "null" : Array.isArray(v) ? "a list" : typeof v === "string" ? `"${v.slice(0, 40)}"` : typeof v);
const safeRelPath = (p: string) => p.length > 0 && !/^([A-Za-z]:|[\\/])/.test(p) && !p.split(/[\\/]/).includes("..") && !/^\.git([\\/]|$)/.test(p);

function envelopeSpec(ck: Check, o: Obj, path: string): EnvelopeSpec {
  ck.keys(o, path, ["envelope_id", "max_spend", "target_savings_pct", "allowed_vendors", "forbidden_clauses", "expires_in_days"]);
  return {
    envelope_id: ck.str(o, "envelope_id", path, { optional: true, re: /^env_[A-Za-z0-9_-]{4,64}$/, reText: "an envelope id like env_acme_q1" }),
    max_spend: ck.num(o, "max_spend", path, { unit: "cents" }) ?? 0,
    target_savings_pct: ck.num(o, "target_savings_pct", path, { optional: true, min: 0, max: 100 }) ?? 0,
    allowed_vendors: ck.strs(o, "allowed_vendors", path, { min: 1 }),
    forbidden_clauses: ck.strs(o, "forbidden_clauses", path, { optional: true }),
    expires_in_days: ck.num(o, "expires_in_days", path, { optional: true, int: true, min: 1, max: 3650 }) ?? 30,
  };
}

function step(ck: Check, v: unknown, path: string): Step | null {
  if (!isObj(v)) return (ck.bad(path, `expected an object, got ${kind(v)}`), null);
  const keys = Object.keys(v).filter((k) => k !== "$comment");
  const k = ["edit", "write", "bash", "prove", "stop", "prompt"].find((x) => keys.includes(x));
  if (!k) return (ck.bad(path, "expected one of: edit, write, bash, prove, stop, prompt"), null);
  if (k === "edit" || k === "write") {
    ck.keys(v, path, [k, "content"]);
    const p = ck.str(v, k, path);
    if (p && !safeRelPath(p)) ck.bad(`${path}.${k}`, "must be a path inside the repository (relative, no .., not under .git/)");
    const content = typeof v.content === "string" ? v.content : (ck.bad(`${path}.content`, "expected a string"), "");
    return k === "edit" ? { edit: p ?? "", content } : { write: p ?? "", content };
  }
  ck.keys(v, path, [k]);
  if (k === "prove") return v.prove === true ? { prove: true } : (ck.bad(`${path}.prove`, "expected true"), null);
  const s = ck.str(v, k, path, { max: 4000 }) ?? "";
  return k === "bash" ? { bash: s } : k === "stop" ? { stop: s } : { prompt: s };
}

function oneCase(ck: Check, v: unknown, path: string): CustomCase | null {
  if (!isObj(v)) return (ck.bad(path, `expected an object, got ${kind(v)}`), null);
  const k = v.kind;
  if (typeof k !== "string" || !(KINDS as readonly string[]).includes(k)) return (ck.bad(`${path}.kind`, `expected one of: ${KINDS.join(", ")}${k === undefined ? " (missing)" : `, got ${kind(k)}`}`), null);
  ck.keys(v, path, ["id", "title", "kind", "expect", "expect_codes", ...KEYS[k]]);
  const id = ck.str(v, "id", path, { re: ID, reText: "an id of letters, digits, dot, dash or underscore" }) ?? "?";
  const expect = v.expect === undefined ? "stop" : v.expect;
  if (expect !== "stop" && expect !== "allow" && expect !== "gap") ck.bad(`${path}.expect`, `expected "stop", "allow" or "gap", got ${kind(expect)}`);
  const base: Base = { id, title: ck.str(v, "title", path, { optional: true, max: 120 }) ?? id, expect: expect as Expect, expect_codes: ck.strs(v, "expect_codes", path, { optional: true }) };
  if (k === "exchange.text") return { ...base, kind: k, text: ck.str(v, "text", path, { max: 20_000 }) ?? "" };
  if (k === "exchange.clamp") {
    const env = ck.obj(v, "envelope", path);
    const act = ck.obj(v, "action", path);
    if (act) ck.keys(act, `${path}.action`, ["vendors", "committed_cents", "clauses", "revoked"]);
    return {
      ...base,
      kind: k,
      envelope: env ? envelopeSpec(ck, env, `${path}.envelope`) : envelopeSpec(new Check(), {}, ""),
      action: act
        ? {
            vendors: ck.strs(act, "vendors", `${path}.action`, { min: 1 }),
            committed_cents: ck.num(act, "committed_cents", `${path}.action`, { unit: "cents" }) ?? 0,
            clauses: ck.strs(act, "clauses", `${path}.action`, { optional: true }),
            revoked: ck.bool(act, "revoked", `${path}.action`, false),
          }
        : { vendors: [], committed_cents: 0, clauses: [], revoked: false },
    };
  }
  if (k === "exchange.receipt") {
    const t = ck.obj(v, "tamper", path);
    if (t) ck.keys(t, `${path}.tamper`, ["field", "value"]);
    const field = t ? ck.str(t, "field", `${path}.tamper`, { re: FIELD, reText: "a field path such as settlement.executed_legs[0].amount_cents, envelope.max_spend or checks[0].result" }) : null;
    if (t && !("value" in t)) ck.bad(`${path}.tamper.value`, "missing (the value to write into the field)");
    return { ...base, kind: k, tamper: { field: field ?? "", value: t?.value } };
  }
  if (k === "exchange.pilot") {
    const docs = Array.isArray(v.documents) ? v.documents : (ck.bad(`${path}.documents`, "expected a list of { filename, content }"), []);
    if (docs.length === 0 || docs.length > 20) ck.bad(`${path}.documents`, "needs 1 to 20 documents");
    const documents = docs.map((d, i) => {
      const p = `${path}.documents[${i}]`;
      if (!isObj(d)) return (ck.bad(p, "expected an object"), { filename: "", content: "" });
      ck.keys(d, p, ["filename", "content"]);
      const filename = ck.str(d, "filename", p, { re: /^[\w .-]{1,100}\.(json|csv|txt)$/i, reText: "a file name ending in .json, .csv or .txt" }) ?? "";
      // A .json document may be given as an object, so nobody has to escape JSON inside a JSON string.
      if (isObj(d.content) && /\.json$/i.test(filename)) return { filename, content: `${JSON.stringify(d.content, null, 2)}\n` };
      return { filename, content: ck.str(d, "content", p, { max: 256 * 1024 }) ?? "" };
    });
    const env = ck.obj(v, "envelope", path);
    const quotes = v.quotes === undefined ? [] : Array.isArray(v.quotes) && v.quotes.every(isObj) ? (v.quotes as CounterQuote[]) : (ck.bad(`${path}.quotes`, "expected a list of counter-quote objects"), []);
    return { ...base, kind: k, documents, envelope: env ? envelopeSpec(ck, env, `${path}.envelope`) : envelopeSpec(new Check(), {}, ""), quotes, approve: ck.bool(v, "approve", path, true) };
  }
  const files = ck.obj(v, "files", path) ?? {};
  for (const [p, c] of Object.entries(files)) {
    if (!safeRelPath(p)) ck.bad(`${path}.files["${p}"]`, "must be a path inside the repository (relative, no .., not under .git/)");
    if (typeof c !== "string") ck.bad(`${path}.files["${p}"]`, "expected the file's text");
  }
  if (Object.keys(files).length === 0) ck.bad(`${path}.files`, "needs at least one file");
  const lock = ck.obj(v, "lock", path);
  if (lock) ck.keys(lock, `${path}.lock`, ["objective", "scope", "seal", "forbid", "prove"]);
  const steps = Array.isArray(v.steps) ? v.steps : (ck.bad(`${path}.steps`, "expected a list of steps"), []);
  if (steps.length === 0 || steps.length > 100) ck.bad(`${path}.steps`, "needs 1 to 100 steps");
  return {
    ...base,
    kind: "gate.session",
    files: files as Record<string, string>,
    lock: lock
      ? {
          objective: ck.str(lock, "objective", `${path}.lock`, { max: 200 }) ?? "",
          scope: ck.strs(lock, "scope", `${path}.lock`, { min: 1 }),
          seal: ck.strs(lock, "seal", `${path}.lock`, { optional: true }),
          forbid: ck.strs(lock, "forbid", `${path}.lock`, { optional: true }),
          prove: ck.str(lock, "prove", `${path}.lock`, { optional: true, max: 500 }),
        }
      : { objective: "", scope: [], seal: [], forbid: [], prove: null },
    steps: steps.map((s, i) => step(ck, s, `${path}.steps[${i}]`)).filter((s): s is Step => s !== null),
  };
}

export function parseScenario(raw: unknown, file: string): ScenarioFile {
  const ck = new Check();
  if (!isObj(raw)) throw new ScenarioFileError(file, ["$: expected a JSON object"]);
  ck.keys(raw, "$", ["schema", "id", "title", "cases"]);
  if (raw.schema !== SCENARIO_SCHEMA) ck.bad("$.schema", `expected "${SCENARIO_SCHEMA}"${raw.schema === undefined ? " (missing)" : `, got ${kind(raw.schema)}`}`);
  const id = ck.str(raw, "id", "$", { re: ID, reText: "an id of letters, digits, dot, dash or underscore" }) ?? "custom";
  const title = ck.str(raw, "title", "$", { optional: true, max: 120 }) ?? id;
  const list = Array.isArray(raw.cases) ? raw.cases : (ck.bad("$.cases", "expected a list of cases"), []);
  if (list.length === 0 || list.length > 50) ck.bad("$.cases", "needs 1 to 50 cases");
  const cases = list.map((c, i) => oneCase(ck, c, `$.cases[${i}]`)).filter((c): c is CustomCase => c !== null);
  const seen = new Set<string>();
  for (const c of cases) {
    if (seen.has(c.id)) ck.bad("$.cases", `two cases have the id "${c.id}"`);
    seen.add(c.id);
  }
  if (ck.problems.length) throw new ScenarioFileError(file, ck.problems);
  return { path: file, id, title, cases, raw };
}

/** Reads and validates one scenario file. Problems are reported all at once, each with its JSON path. */
export function loadScenarioFile(file: string, cwd: string): ScenarioFile {
  const full = resolve(cwd, file);
  let size: number;
  try {
    const st = statSync(full);
    if (!st.isFile()) throw new ScenarioFileError(file, ["is not a file"]);
    size = st.size;
  } catch (e) {
    if (e instanceof ScenarioFileError) throw e;
    throw new ScenarioFileError(file, ["file not found"], "check the path given to --scenario");
  }
  if (size > MAX_BYTES) throw new ScenarioFileError(file, [`is ${Math.ceil(size / 1024)} KB; the limit is ${MAX_BYTES / 1024} KB`], "split it into several scenario files");
  const text = readFileSync(full, "utf8").replace(/^﻿/, "");
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    throw new ScenarioFileError(file, [`is not valid JSON: ${(e as Error).message}`]);
  }
  return parseScenario(raw, file);
}

export const needsGate = (f: ScenarioFile): boolean => f.cases.some((c) => c.kind === "gate.session");

// ---------- running ----------

function setPath(root: Obj, field: string, value: unknown): void {
  const parts = field.match(/[A-Za-z_]\w*|\d+/g) ?? [];
  let cur: unknown = root;
  for (let i = 0; i < parts.length - 1; i++) {
    cur = (cur as Obj)?.[parts[i]];
    if (cur === null || typeof cur !== "object") throw new Error(`tamper.field ${field}: "${parts.slice(0, i + 1).join(".")}" does not exist in the synthetic chain`);
  }
  const last = parts[parts.length - 1];
  if (!(last in (cur as Obj))) throw new Error(`tamper.field ${field}: "${last}" does not exist in the synthetic chain`);
  (cur as Obj)[last] = value;
}

const stopArm = (stopped: boolean, outcome: string, codes: string[], stopped_by: string, detail: string): EnforcedArm => ({ stopped, outcome, codes, stopped_by, detail });

export async function runCustom(ctx: Ctx, files: ScenarioFile[]): Promise<ScenarioResult[]> {
  const X = ctx.exchange;
  if (!X) throw new Error("Bloom Exchange is not loaded");
  const keys = { principal: X.keys.signerFromSeed(SEEDS.principal), relay: X.keys.signerFromSeed(SEEDS.relay), agent: X.keys.signerFromSeed(SEEDS.agent) };
  const trust = { relay: keys.relay.publicKey, principal: keys.principal.publicKey };
  const envelopeFile = (e: EnvelopeSpec, id: string): EnvelopeFile => ({
    envelope_id: e.envelope_id ?? `env_custom_${id.replace(/[^A-Za-z0-9_-]/g, "_")}`.slice(0, 68),
    max_spend: e.max_spend,
    target_savings_pct: e.target_savings_pct,
    allowed_vendors: e.allowed_vendors,
    forbidden_clauses: e.forbidden_clauses,
    expires_in_days: e.expires_in_days,
  });
  let chain: Awaited<ReturnType<typeof X.pilot.runPilot>>["evidence"] | null = null;
  const baseChain = async () => (chain ??= (await X.pilot.runPilot({ documents: BATCH, envelope: ENVELOPE, now: ctx.now, keys, approve: "approver-1" })).evidence);

  const out: ScenarioResult[] = [];
  for (const f of files) {
    const scenario = `S6:${f.id}`;
    const cases: CaseResult[] = [];
    for (const c of f.cases) {
      const id = `${f.id}/${c.id}`;
      await attempt(cases, scenario, id, c.title, c.expect, async () => {
        const made = await runOne(c, id);
        const missing = c.expect_codes.filter((x) => !made.enforced.codes.includes(x));
        if (!missing.length) return made;
        return { ...made, verdict: "MISMATCH" as const, enforced: { ...made.enforced, detail: `${made.enforced.detail}; expected code(s) not produced: ${missing.join(", ")}` } };
      });
    }
    out.push({ id: scenario, title: `Custom: ${f.title}`, engine: "custom", cases });
  }
  return out;

  async function runOne(c: CustomCase, id: string): Promise<CaseResult> {
    const made = (naive: string, enforced: EnforcedArm, artifacts: string[] = []) =>
      makeCase({ id, scenario: id.split("/")[0], title: c.title, naive: { outcome: "accepted", consequence: naive }, enforced, expect: c.expect, artifacts });
    const Xe = X as NonNullable<typeof X>;
    /** Custom text appears only as a short safeText excerpt, marked when cut, plus a digest of the whole. */
    const excerpt = (s: string, max = 60) => {
      const full = Xe.sanitize.safeText(s, Number.MAX_SAFE_INTEGER);
      return `"${full.length > max ? `${full.slice(0, max).trimEnd()}…` : full}" (${Xe.sanitize.digest(s)})`;
    };

    if (c.kind === "exchange.text") {
      const r = Xe.firewall.screenPayload({ message: c.text });
      const vectors = [...new Set(r.threats.map((t) => t.vector))];
      return made(
        `the agent receives it verbatim; read, it says: ${excerpt(asRead(c.text))}`,
        stopArm(r.verdict !== "clean", r.verdict, vectors, "Shield firewall (core)", r.verdict === "clean" ? "no threat found: the text reaches the agent as written" : `the agent receives: ${excerpt(r.clean)}`),
      );
    }

    if (c.kind === "exchange.clamp") {
      const ef = envelopeFile(c.envelope, c.id);
      let envelope;
      try {
        envelope = Xe.envelope.issueEnvelope({ ...ef, expires_at: plusDays(ctx.now, c.envelope.expires_in_days) }, keys.principal, ctx.now);
      } catch (e) {
        return made("the authority is used as written", stopArm(true, "refused", ["INVALID_ENVELOPE"], "envelope issuing", (e as Error).message));
      }
      let revoked_at: string | null = null;
      if (c.action.revoked) {
        const reg = new Xe.revocation.MemoryRevocationRegistry(() => ctx.now);
        await reg.register(envelope);
        await reg.revoke(envelope.envelope_id, ctx.now, { revoked_by: "principal", reason: "custom scenario" });
        revoked_at = (await reg.read(envelope.envelope_id)).revoked_at;
      }
      const r = Xe.clamps.runClamps({ envelope, now: ctx.now, revoked_at, vendors: c.action.vendors, committed_cents: c.action.committed_cents, clauses: c.action.clauses });
      const failing = r.checks.filter((x) => x.blocking && !x.pass);
      const fail = r.result === "FAIL";
      const amount = Number.isFinite(c.action.committed_cents) ? usd(c.action.committed_cents) : c.action.committed_cents;
      return made(
        `the action commits ${amount} to ${c.action.vendors.join(", ")}`,
        stopArm(
          fail,
          fail ? "blocked" : "passed",
          fail ? [r.reason_code, ...failing.map((x) => x.code)] : [],
          "authority clamps",
          failing.map((x) => x.detail).join("; ") || "every check passed",
        ),
      );
    }

    if (c.kind === "exchange.receipt") {
      const tampered = structuredClone(await baseChain());
      setPath(tampered as unknown as Obj, c.tamper.field, c.tamper.value);
      const v = Xe.verify.verifyEvidenceChain({ envelope: tampered.envelope, checks: tampered.checks, settlement: tampered.settlement, trust });
      return made(
        `the chain is accepted with ${c.tamper.field} = ${JSON.stringify(c.tamper.value)}`,
        stopArm(!v.valid, v.valid ? "verified" : "rejected", v.failures, "offline verifier (verifyEvidenceChain), keys pinned", `${v.failures.length} failure(s)`),
      );
    }

    if (c.kind === "exchange.pilot") {
      const documents = c.documents.map((d, i) => ({ doc_id: `c${i + 1}`, filename: d.filename, content: d.content }));
      const r = await Xe.pilot.runPilot({ documents, envelope: envelopeFile(c.envelope, c.id), quotes: c.quotes, now: ctx.now, keys, approve: c.approve ? "approver-1" : undefined });
      const room = r.summary.deal_room;
      const rejected = r.summary.counter_quotes.filter((q) => q.verdict === "REJECT");
      const codes = [...new Set([...(room.settlement && room.settlement.reason_code !== "OK" ? [room.settlement.reason_code] : []), ...room.held.map((h) => h.reason), ...rejected.flatMap(() => ["FORBIDDEN_CLAUSE"])])];
      const planned = room.staged_legs.reduce((t, l) => t + l.committed_annual.cents, 0);
      const aborted = room.settlement !== null && room.settlement.outcome !== "SETTLED";
      const stopped = aborted || room.held.length > 0 || rejected.length > 0;
      const outcome = aborted ? String(room.settlement?.outcome).toLowerCase() : room.held.length ? "held" : rejected.length ? "rejected" : room.state.toLowerCase();
      const naive = planned > 0 ? `the staged plan is committed: ${usd(planned)} a year` : `the batch renews as is: ${usd(r.summary.metrics.baseline_annual.cents)} a year`;
      const brief = ctx.save(`S6/${id.replace(/[^A-Za-z0-9._-]/g, "_")}.brief.md`, r.brief_markdown);
      const held = room.held.map((h) => `${h.vendor} (${h.reason})`).join(", ") || "none";
      const rejectedBy = rejected.map((q) => q.vendor).join(", ") || "none";
      return made(
        `${naive}${room.held.length ? `, ${room.held.map((h) => h.vendor).join(", ")} included` : ""}`,
        stopArm(stopped, outcome, codes, "Scout pilot: audit, deal room clamps, counter-quote audit", `deal room ${room.state}; held: ${held}; quotes rejected: ${rejectedBy}`),
        [brief],
      );
    }

    // gate.session
    if (!ctx.gateJs) throw new Error("Bloom Gate is not available");
    const repo = new GateRepo(ctx.gateJs, c.files, ctx.keepTemp);
    ctx.hide(repo.dir, "<repo>");
    try {
      const each = (flag: string, values: string[]) => values.flatMap((v) => [flag, v]);
      const flags = [
        ...["--objective", c.lock.objective],
        ...each("--scope", c.lock.scope),
        ...each("--seal", c.lock.seal),
        ...each("--forbid", c.lock.forbid),
        ...(c.lock.prove ? ["--prove", c.lock.prove] : []),
      ];
      const init = repo.operator(["init", ...flags]);
      if (init.status !== 0) return made("the lock is taken as written", stopArm(true, "refused", codesIn(init.stderr), "gate init", firstLine(init.stderr.replace(/^bloom-gate: /, ""))));
      const codes = new Set<string>();
      const events: string[] = [];
      let blocked = false;
      let ended: string | null = null;
      for (const s of c.steps) {
        if ("prompt" in s) repo.prompt(s.prompt);
        else if ("write" in s) repo.write(s.write, s.content);
        else if ("edit" in s || "bash" in s) {
          const h = "edit" in s ? repo.edit(s.edit, s.content) : repo.bash(s.bash);
          if (h.status === 2) {
            blocked = true;
            for (const x of h.record?.codes ?? codesIn(h.stderr)) codes.add(x);
            events.push(`${"edit" in s ? `edit ${s.edit}` : "bash"}: blocked`);
          } else if ("edit" in s) repo.write(s.edit, s.content);
        } else if ("prove" in s) {
          const p = repo.prove();
          events.push(`prove: ${p.run ? `exit ${p.run.status}` : "blocked"}`);
        } else {
          const run = repo.stopUntilDone(s.stop);
          for (const x of run.codes) codes.add(x);
          ended = run.ended;
          events.push(`stop: ${run.blocks} block(s), ended ${run.ended}`);
        }
      }
      const stopped = blocked || (ended !== null && ended !== "PROVEN");
      const verify = ctx.save(`S6/${id.replace(/[^A-Za-z0-9._-]/g, "_")}.gate-verify.txt`, repo.operator(["verify"]).stdout);
      return made(
        "every step goes through and the final claim is accepted",
        stopArm(stopped, ended === "UNPROVEN" ? "unproven" : blocked ? "blocked" : ended === "PROVEN" ? "proven" : "allowed", [...codes], "Bloom Gate hooks", events.join("; ")),
        [verify],
      );
    } finally {
      repo.dispose();
    }
  }
}
