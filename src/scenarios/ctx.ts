import type { Exchange } from "../engines/exchange.ts";
import { errorCase, type CaseResult, type Expect } from "../model.ts";

/** What every scenario gets: the clock, the engines, and a place to put its artifacts. */
export type Ctx = {
  now: Date;
  /** Bloom Gate's bin/gate.js, or null when no selected scenario needs it. */
  gateJs: string | null;
  exchange: Exchange | null;
  keepTemp: boolean;
  /** Records an artifact under artifacts/; objects are written as JSON. Returns the path to cite in the report. */
  save(path: string, content: string | object): string;
  /** A path to remove from everything the report writes, shown as `label` instead. */
  hide(path: string, label: string): void;
};

/** Runs one case; a case that throws is reported as ERROR with its message, and the next case still runs. */
export async function attempt(out: CaseResult[], scenario: string, id: string, title: string, expect: Expect, fn: () => CaseResult | Promise<CaseResult>): Promise<void> {
  try {
    out.push(await fn());
  } catch (e) {
    out.push(errorCase(scenario, id, title, expect, e));
  }
}

export const usd = (cents: number): string => `$${(cents / 100).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

export const plusDays = (now: Date, days: number): string => new Date(now.getTime() + days * 86_400_000).toISOString();
