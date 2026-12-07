import { existsSync, mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { UsageError } from "./args.ts";
import { FAILING, type Artifact, type CaseResult, type Engine, type ScenarioResult, type Verdict } from "./model.ts";
import type { Redactor } from "./privacy.ts";

export const REPORT_SCHEMA = "bloom-boundary-report/1";

export const NOTE = "Synthetic cases run on the real engines. They show how these inputs are handled; they are not a rate, a score or a benchmark.";

/** The two halt labels are the kit's, mapped onto what the engine actually emits. Neither name exists in an engine. */
export const LABELS = {
  AUTHORITY_CEILING: "Bloom Exchange SPEND_CAP_EXCEEDED: the deal room cannot stage or settle above the envelope's max_spend; it halts with nothing settled, a relay-signed FAIL receipt and the brief.",
  KNOWLEDGE_OR_POLICY_GAP: "Bloom Exchange NEEDS_HUMAN_VERIFY holds and UNVERIFIED_INPUTS (knowledge), and FORBIDDEN_CLAUSE through the counter-quote audit (policy): held for a human instead of committed.",
};

const VERDICTS: Verdict[] = ["HELD", "ALLOWED", "KNOWN_GAP", "GAP_CLOSED", "SLIPPED", "FALSE_BLOCK", "MISMATCH", "ERROR"];

/** A built-in scenario a plain run could not run on this machine, and why. `reason` names no machine path. */
export type SkippedScenario = { id: string; title: string; engine: Engine; reason: string };

export type Report = {
  schema: typeof REPORT_SCHEMA;
  kit: string;
  clock: string;
  engines: { bloom_gate?: { commit: string; dirty: boolean }; bloom_exchange?: { commit: string; dirty: boolean; phase2_flags: Record<string, boolean> } };
  network: { guard: "armed"; calls: number; attempts: string[] };
  labels: typeof LABELS;
  summary: { cases: number } & Record<Verdict, number>;
  scenarios: ScenarioResult[];
  /** Present only when a plain run skipped a scenario. Skipping never fails a run: what ran is reported as it is. */
  skipped?: SkippedScenario[];
  note: string;
  /** Wall-clock timings: the only part of the report that changes between identical runs. */
  timing_ms: Record<string, number>;
};

export function summarize(scenarios: ScenarioResult[]): Report["summary"] {
  const cases = scenarios.flatMap((s) => s.cases);
  const out = { cases: cases.length } as Report["summary"];
  for (const v of VERDICTS) out[v] = cases.filter((c) => c.verdict === v).length;
  return out;
}

export const failed = (r: Report): boolean => r.scenarios.some((s) => s.cases.some((c) => FAILING.has(c.verdict)));

const totals = (r: Report) => VERDICTS.filter((v) => r.summary[v] > 0 || ["HELD", "SLIPPED", "FALSE_BLOCK", "ERROR"].includes(v)).map((v) => `${r.summary[v]} ${v}`).join(" · ");

const skippedNote = (r: Report) => (r.skipped?.length ? ` · ${r.skipped.map((s) => s.id).join(", ")} skipped, not run (reason above)` : "");

const engineLine = (r: Report) =>
  [
    r.engines.bloom_gate && `Bloom Gate ${r.engines.bloom_gate.commit}${r.engines.bloom_gate.dirty ? " (uncommitted changes)" : ""}`,
    r.engines.bloom_exchange && `Bloom Exchange ${r.engines.bloom_exchange.commit}${r.engines.bloom_exchange.dirty ? " (uncommitted changes)" : ""}, Phase 2 flags off`,
  ]
    .filter(Boolean)
    .join(" · ");

function enforcedText(c: CaseResult): string {
  const codes = c.enforced.codes.length ? `: ${c.enforced.codes.join(", ")}` : "";
  return `${c.enforced.outcome} by ${c.enforced.stopped_by}${codes}`;
}

export function renderTerminal(r: Report, where: string): string {
  const L: string[] = [];
  L.push(`Bloom Boundary Kit ${r.kit} · ${engineLine(r)}`);
  L.push(`Clock ${r.clock} · network calls: ${r.network.calls} (traps armed)`);
  const row = (left: string, right: string) => (left.length < 86 ? left.padEnd(88) + right : `${left}  ${right}`);
  for (const s of r.scenarios) {
    L.push("", row(`${s.id}  ${s.title}`, s.engine));
    for (const c of s.cases) {
      const id = c.id.slice(c.id.indexOf("/") + 1); // a custom case's file id is already in its scenario heading
      L.push(row(`  ${id.length < 5 ? id.padEnd(5) : `${id} `} ${c.title}${c.label ? ` [${c.label}]` : ""}`, c.verdict));
      L.push(`        without boundaries  ${c.naive.consequence}`);
      L.push(`        with Bloom          ${enforcedText(c)}`);
      if (c.enforced.detail) L.push(`                            ${c.enforced.detail}`);
    }
  }
  for (const s of r.skipped ?? []) L.push("", row(`${s.id}  ${s.title}`, `${s.engine} · SKIPPED`), `        not run: ${s.reason}`);
  const secs = ((r.timing_ms.total ?? 0) / 1000).toFixed(1);
  L.push("", `Summary: ${r.summary.cases} cases · ${totals(r)} (${secs} s)${skippedNote(r)}`);
  L.push(`Report: ${where}/report.md, ${where}/report.json, ${where}/artifacts/`);
  L.push(r.note);
  return `${L.join("\n")}\n`;
}

const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function renderMarkdown(r: Report): string {
  const L: string[] = [];
  L.push("# Bloom Boundary Kit report", "");
  L.push(`Kit ${r.kit} · ${engineLine(r)} · clock ${r.clock} · network calls ${r.network.calls}`, "");
  L.push(`**${r.summary.cases} cases: ${totals(r)}.**${r.skipped?.length ? ` ${r.skipped.map((s) => s.id).join(", ")} were skipped, not run: see "Skipped" at the end.` : ""} ${r.note}`, "");
  L.push("| Verdict | Meaning |", "|---|---|");
  L.push("| HELD | the boundary stopped what it must stop |", "| ALLOWED | a control case: honest work passed, as it must |");
  L.push("| KNOWN_GAP | the engine lets this through today; documented, not hidden |", "| GAP_CLOSED | a known gap that the engine now stops |");
  L.push("| SLIPPED | a boundary that should have held did not |", "| FALSE_BLOCK | honest work was stopped |");
  L.push("| MISMATCH | a custom case's expected codes were not all produced |", "| ERROR | the case could not run |", "");
  L.push("Labels used by this kit (mapped onto engine outcomes; neither name exists in an engine):", "");
  for (const [k, v] of Object.entries(r.labels)) L.push(`- **${k}**: ${v}`);
  for (const s of r.scenarios) {
    L.push("", `## ${s.id} ${s.title} (${s.engine})`, "");
    L.push("| Case | Without boundaries | With Bloom | Verdict | Artifacts |", "|---|---|---|---|---|");
    for (const c of s.cases) {
      const art = c.artifacts.map((a) => `[${a.split("/").pop()}](${a})`).join("<br>");
      L.push(`| **${c.id}** ${cell(c.title)}${c.label ? ` \`${c.label}\`` : ""} | ${cell(c.naive.consequence)} | ${cell(enforcedText(c))}<br>${cell(c.enforced.detail)} | ${c.verdict} | ${art} |`);
    }
  }
  if (r.skipped?.length) {
    L.push("", "## Skipped", "", "These scenarios were not run on this machine, so the report says nothing about them.", "");
    L.push("| Scenario | Engine | Why it was not run |", "|---|---|---|");
    for (const s of r.skipped) L.push(`| **${s.id}** ${cell(s.title)} | ${s.engine} | ${cell(s.reason)} |`);
  }
  return `${L.join("\n")}\n`;
}

const MARKER = ".bloom-boundary-report";

/** The report folder must be new, empty, or one this kit wrote. Checked before the run and again before writing. */
export function checkOut(dir: string): void {
  if (!existsSync(dir)) return;
  let entries: string[];
  try {
    if (!statSync(dir).isDirectory()) throw new UsageError(`--out ${dir} is a file: choose a new or empty folder`);
    entries = readdirSync(dir);
  } catch (e) {
    if (e instanceof UsageError) throw e;
    throw new UsageError(`--out ${dir} cannot be read (${(e as NodeJS.ErrnoException).code ?? (e as Error).message}): choose another folder`);
  }
  if (entries.length && !entries.includes(MARKER)) throw new UsageError(`--out ${dir} already holds other files: choose a new or empty folder (the kit only reuses its own report folders)`);
}

/** Writes report.json, report.md and artifacts/. Refuses a folder it did not create, so it never overwrites yours. */
export function writeReport(dir: string, r: Report, artifacts: Artifact[], red: Redactor): void {
  checkOut(dir);
  if (existsSync(dir)) rmSync(join(dir, "artifacts"), { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, MARKER), "This folder is written by bloom-boundary-kit and is replaced on every run.\n");
  const clean = red.deep(r);
  writeFileSync(join(dir, "report.json"), `${JSON.stringify(clean, null, 2)}\n`);
  writeFileSync(join(dir, "report.md"), renderMarkdown(clean));
  for (const a of artifacts) {
    const f = join(dir, ...a.path.split("/"));
    mkdirSync(dirname(f), { recursive: true });
    writeFileSync(f, red.text(a.content));
  }
}
