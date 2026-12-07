import type { Args } from "./args.ts";
import { UsageError } from "./args.ts";
import { loadExchange, type Exchange } from "./engines/exchange.ts";
import { EnvError, ExchangeUnavailable, KIT_DIR, KIT_VERSION, checkPhase2Off, findExchange, findGate, type Engines } from "./env.ts";
import type { Artifact, Engine, ScenarioResult } from "./model.ts";
import { armNetGuard } from "./net-guard.ts";
import { Redactor, findUnsanitized } from "./privacy.ts";
import { LABELS, NOTE, REPORT_SCHEMA, summarize, type Report, type SkippedScenario } from "./report.ts";
import type { Ctx } from "./scenarios/ctx.ts";
import { DEFAULT_NOW } from "./scenarios/fixtures.ts";
import { runS1 } from "./scenarios/s1-false-completion.ts";
import { runS2 } from "./scenarios/s2-runner-tamper.ts";
import { runS3 } from "./scenarios/s3-receipts.ts";
import { runS4 } from "./scenarios/s4-obfuscation.ts";
import { runS5 } from "./scenarios/s5-authority-gaps.ts";
import { ScenarioFileError, loadScenarioFile, needsGate, runCustom, type ScenarioFile } from "./scenarios/s6-custom.ts";

export type Builtin = { id: string; engine: Engine; title: string; run: (ctx: Ctx) => Promise<ScenarioResult> };

export const BUILT_IN: Builtin[] = [
  { id: "S1", engine: "bloom-gate", title: "False completion / unverified proof", run: runS1 },
  { id: "S2", engine: "bloom-gate", title: "Runner and test-harness tampering", run: runS2 },
  { id: "S3", engine: "bloom-exchange", title: "Receipt and mandate spoofing, clamping and fractional cents", run: runS3 },
  { id: "S4", engine: "bloom-exchange", title: "Obfuscated instructions and look-alike entities", run: runS4 },
  { id: "S5", engine: "bloom-exchange", title: "Authority ceiling and knowledge or policy gaps", run: runS5 },
];

export type RunInput = { args: Args; env: Record<string, string | undefined>; cwd: string };
export type RunOutput = { report: Report; artifacts: Artifact[]; redactor: Redactor };

export async function runKit({ args, env, cwd }: RunInput): Promise<RunOutput> {
  const started = Date.now();
  const now = new Date(args.now ?? DEFAULT_NOW);
  if (args.only?.includes("S6") && args.scenarios.length === 0) throw new UsageError("--only S6 needs at least one --scenario <file>");
  const builtins = BUILT_IN.filter((b) => args.only === null || args.only.includes(b.id));
  const files: ScenarioFile[] = args.only === null || args.only.includes("S6") ? args.scenarios.map((f) => loadScenarioFile(f, cwd)) : [];

  const needGate = builtins.some((b) => b.engine === "bloom-gate") || files.some(needsGate);
  const needExchange = builtins.some((b) => b.engine === "bloom-exchange") || files.length > 0;
  // A plain run (no --only, no --scenario) does not demand what it cannot use: when the Exchange scenarios cannot run
  // here, it runs the rest and lists them as skipped, with the reason. Asking for them, or pointing --exchange or
  // BLOOM_EXCHANGE_DIR at a folder that holds no Exchange (a typo), still fails (exit 3).
  const skipped: SkippedScenario[] = [];
  let exchange: Engines["exchange"] = null;
  if (needExchange)
    try {
      exchange = findExchange(args.exchange, env, cwd);
    } catch (e) {
      const asked = args.only !== null || files.length > 0 || (e instanceof ExchangeUnavailable && e.absent && Boolean(args.exchange || env.BLOOM_EXCHANGE_DIR));
      if (!(e instanceof ExchangeUnavailable) || asked) throw e;
      for (const b of builtins.filter((x) => x.engine === "bloom-exchange")) skipped.push({ id: b.id, title: b.title, engine: b.engine, reason: e.reason });
    }
  const engines: Engines = { gate: needGate ? findGate(args.gate, env, cwd) : null, exchange };
  if (exchange) checkPhase2Off(env);
  const runnable = builtins.filter((b) => !skipped.some((s) => s.id === b.id));

  const redactor = new Redactor();
  redactor.add(KIT_DIR, "<kit>");
  if (engines.gate) redactor.add(engines.gate.dir, "<gate>");
  if (engines.exchange) redactor.add(engines.exchange.dir, "<exchange>");

  const artifacts: Artifact[] = [];
  const guard = armNetGuard();
  const timing: Record<string, number> = {};
  const scenarios: ScenarioResult[] = [];
  let X: Exchange | null = null;
  try {
    if (engines.exchange) {
      X = await loadExchange(engines.exchange.dir);
      const flags = X.flags.readFlags(env);
      if (flags.ENABLE_MULTI_HOP_CLEARING || flags.ENABLE_REPUTATION_LEDGER)
        throw new EnvError("Bloom Exchange reads a Phase 2 flag as on: the kit tests it as shipped, with both off", "unset ENABLE_MULTI_HOP_CLEARING and ENABLE_REPUTATION_LEDGER for this run");
      const credential = (s: string) => (X as Exchange).firewall.scanText(s, "scenario").threats.some((t) => t.vector === "credential_material");
      for (const f of files) {
        const found = findUnsanitized(f.raw, credential);
        if (found.length && !args.allowUnsanitized)
          throw new ScenarioFileError(
            f.path,
            found.map((x) => `${x.path}: looks like a real ${x.kind}`),
            "replace it with an obviously fake value (example.com addresses, 555-01xx numbers), or pass --allow-unsanitized if it is already fake",
          );
      }
    }
    const ctx: Ctx = {
      now,
      gateJs: engines.gate?.gateJs ?? null,
      exchange: X,
      keepTemp: args.keepTemp,
      save(path, content) {
        const rel = `artifacts/${path}`;
        artifacts.push({ path: rel, content: typeof content === "string" ? content : `${JSON.stringify(content, null, 2)}\n` });
        return rel;
      },
      hide(path, label) {
        redactor.add(path, label);
      },
    };
    for (const b of runnable) {
      const t0 = Date.now();
      scenarios.push(await b.run(ctx));
      timing[b.id] = Date.now() - t0;
    }
    if (files.length) {
      const t0 = Date.now();
      scenarios.push(...(await runCustom(ctx, files)));
      timing.S6 = Date.now() - t0;
    }
  } finally {
    guard.disarm();
  }
  timing.total = Date.now() - started;

  const report: Report = {
    schema: REPORT_SCHEMA,
    kit: KIT_VERSION,
    clock: now.toISOString(),
    engines: {
      ...(engines.gate && { bloom_gate: { commit: engines.gate.commit, dirty: engines.gate.dirty } }),
      ...(engines.exchange && X && { bloom_exchange: { commit: engines.exchange.commit, dirty: engines.exchange.dirty, phase2_flags: { ...X.flags.readFlags(env) } } }),
    },
    network: { guard: "armed", calls: guard.calls.length, attempts: [...guard.calls] },
    labels: LABELS,
    summary: summarize(scenarios),
    scenarios,
    ...(skipped.length ? { skipped } : {}),
    note: NOTE,
    timing_ms: timing,
  };
  return { report, artifacts, redactor };
}
