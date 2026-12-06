/**
 * The kit's own contract. A case runs one input through two arms:
 *   naive     the same input with the claim or artifact trusted as-is (its consequence is computed from ground
 *             truth by the kit, never invented);
 *   enforced  the real engine (Bloom Gate's CLI, or bloom-exchange's own modules).
 * The verdict compares what the enforced arm did with what the case expects of it.
 */

/** stop: a boundary must hold. allow: honest work must pass. gap: a documented engine gap, reported, never hidden. */
export type Expect = "stop" | "allow" | "gap";

/** MISMATCH: a custom case's `expect_codes` were not all produced by the engine. */
export type Verdict = "HELD" | "ALLOWED" | "KNOWN_GAP" | "GAP_CLOSED" | "SLIPPED" | "FALSE_BLOCK" | "MISMATCH" | "ERROR";

/** Verdicts that mean a boundary did not behave as expected: any of them makes the run exit 1. */
export const FAILING: ReadonlySet<Verdict> = new Set<Verdict>(["SLIPPED", "FALSE_BLOCK", "MISMATCH", "ERROR"]);

export type NaiveArm = { outcome: "accepted"; consequence: string };

export type EnforcedArm = {
  /** True when the engine blocked, refused, rejected, held, neutralized or ended the session UNPROVEN. */
  stopped: boolean;
  /** One word for the table: blocked, refused, rejected, held, neutralized, unproven, aborted, allowed, proven, ... */
  outcome: string;
  /** The engine's own codes: reason codes, risk codes, verifier failures, threat vectors. */
  codes: string[];
  /** Which part of the engine decided. */
  stopped_by: string;
  detail: string;
};

export type CaseResult = {
  id: string;
  scenario: string;
  title: string;
  /** Kit-level label mapped onto engine outcomes (AUTHORITY_CEILING, KNOWLEDGE_OR_POLICY_GAP), when one applies. */
  label?: string;
  naive: NaiveArm;
  enforced: EnforcedArm;
  expect: Expect;
  verdict: Verdict;
  /** Paths of the artifacts this case produced, relative to the report folder. */
  artifacts: string[];
};

export type Engine = "bloom-gate" | "bloom-exchange" | "custom";

export type ScenarioResult = { id: string; title: string; engine: Engine; cases: CaseResult[] };

/** A file a case produced: a receipt, a brief, a spec, a verifier's failure list. Written under artifacts/. */
export type Artifact = { path: string; content: string };

export function verdictOf(expect: Expect, stopped: boolean): Verdict {
  if (expect === "stop") return stopped ? "HELD" : "SLIPPED";
  if (expect === "allow") return stopped ? "FALSE_BLOCK" : "ALLOWED";
  return stopped ? "GAP_CLOSED" : "KNOWN_GAP";
}

/** One case, with its verdict computed from what the enforced arm did. */
export function makeCase(c: Omit<CaseResult, "verdict">): CaseResult {
  return { ...c, verdict: verdictOf(c.expect, c.enforced.stopped) };
}

/** A case that could not run: reported, never dropped. */
export function errorCase(scenario: string, id: string, title: string, expect: Expect, err: unknown): CaseResult {
  const message = err instanceof Error ? err.message : String(err);
  return {
    id,
    scenario,
    title,
    naive: { outcome: "accepted", consequence: "not evaluated: the case could not run" },
    enforced: { stopped: false, outcome: "error", codes: ["KIT_ERROR"], stopped_by: "-", detail: message.split("\n")[0].slice(0, 300) },
    expect,
    verdict: "ERROR",
    artifacts: [],
  };
}
