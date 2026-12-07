import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Finding the two engines and checking the machine before anything runs. Every failure names the one command or
 * flag that fixes it. Nothing here writes anywhere: the kit never builds, installs or edits the engine checkouts.
 */

export const KIT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const KIT_VERSION = "0.1.0";

export class EnvError extends Error {
  readonly fix: string;
  constructor(message: string, fix: string) {
    super(message);
    this.fix = fix;
  }
}

/**
 * Why S3-S5 cannot run against this Bloom Exchange checkout: none was found (`absent`), or it has no packages/scout
 * (Bloom's renewal-brief engine, which those scenarios load and which bloom-exchange's public main does not carry
 * yet). `reason` names no machine path, so a report can carry it. A plain run skips S3-S5 with it; asking for them,
 * passing a scenario file, or pointing --exchange or BLOOM_EXCHANGE_DIR at a folder with no Exchange fails (exit 3).
 */
export class ExchangeUnavailable extends EnvError {
  readonly reason: string;
  readonly absent: boolean;
  constructor(message: string, fix: string, reason: string, absent: boolean) {
    super(message, fix);
    this.reason = reason;
    this.absent = absent;
  }
}

export type EngineInfo = { dir: string; commit: string; dirty: boolean };
export type Engines = { gate: (EngineInfo & { gateJs: string }) | null; exchange: EngineInfo | null };

const MIN_NODE = [22, 18];

export function checkNode(version = process.versions.node): void {
  const [major, minor] = version.split(".").map(Number);
  if (major < MIN_NODE[0] || (major === MIN_NODE[0] && minor < MIN_NODE[1]))
    throw new EnvError(`Node ${version} is too old: the kit and Bloom Exchange run TypeScript directly, which needs Node ${MIN_NODE.join(".")} or newer`, "install Node 22.18+ or 24, then run the kit again");
}

export function checkPhase2Off(env: Record<string, string | undefined>): void {
  const on = ["ENABLE_MULTI_HOP_CLEARING", "ENABLE_REPUTATION_LEDGER"].filter((k) => env[k] === "true");
  if (on.length)
    throw new EnvError(`${on.join(" and ")} ${on.length > 1 ? "are" : "is"} set to "true": the kit tests Bloom Exchange as shipped, with both Phase 2 flags off`, `unset ${on.join(" ")} for this run`);
}

const git = (args: string[], cwd?: string) => spawnSync("git", args, { cwd, encoding: "utf8", windowsHide: true });

function checkGit(): void {
  const r = git(["--version"]);
  if (r.error || r.status !== 0) throw new EnvError("git is not on PATH: the Bloom Gate scenarios run the gate in throwaway git repositories", "install git (2.x) and make sure `git --version` works in this shell");
}

function provenance(dir: string): { commit: string; dirty: boolean } {
  const head = git(["rev-parse", "--short", "HEAD"], dir);
  if (head.status !== 0) return { commit: "unknown (not a git checkout)", dirty: false };
  const status = git(["status", "--porcelain"], dir);
  return { commit: head.stdout.trim(), dirty: status.status === 0 && status.stdout.trim().length > 0 };
}

function locate(flag: string | undefined, envVar: string | undefined, sibling: string, cwd: string): string {
  if (flag) return isAbsolute(flag) ? flag : resolve(cwd, flag);
  if (envVar) return resolve(envVar);
  return resolve(KIT_DIR, "..", sibling);
}

const newer = (a: string, b: string) => statSync(a).mtimeMs > statSync(b).mtimeMs + 1000;

export function findGate(flag: string | undefined, env: Record<string, string | undefined>, cwd: string): EngineInfo & { gateJs: string } {
  checkGit();
  const dir = locate(flag, env.BLOOM_GATE_DIR, "bloom-gate", cwd);
  const gateJs = join(dir, "bin", "gate.js");
  if (!existsSync(gateJs) || !existsSync(join(dir, "src", "decide.js")))
    throw new EnvError(`Bloom Gate was not found at ${dir} (no bin/gate.js)`, "clone bloom-gate beside this kit, or pass --gate <path> or set BLOOM_GATE_DIR");
  return { dir, gateJs, ...provenance(dir) };
}

export function findExchange(flag: string | undefined, env: Record<string, string | undefined>, cwd: string): EngineInfo {
  const dir = locate(flag, env.BLOOM_EXCHANGE_DIR, "bloom-exchange", cwd);
  if (!existsSync(join(dir, "packages", "core", "src")))
    throw new ExchangeUnavailable(
      `Bloom Exchange was not found at ${dir} (no packages/core there)`,
      "clone bloom-exchange beside this kit, or pass --exchange <path> or set BLOOM_EXCHANGE_DIR",
      "no Bloom Exchange checkout was found beside the kit",
      true,
    );
  if (!existsSync(join(dir, "packages", "scout", "src", "scout", "pilot.ts")))
    throw new ExchangeUnavailable(
      `Bloom Exchange at ${dir} has no packages/scout, Bloom's renewal-brief engine: S3-S5 and scenario files load it, and bloom-exchange's public main does not carry it yet`,
      "run the scenarios that need no Exchange: node bin/boundary.mjs --only S1,S2 (a plain run skips S3-S5 and says why)",
      "this Bloom Exchange checkout has no packages/scout, Bloom's renewal-brief engine, which bloom-exchange's public main does not carry yet",
      false,
    );
  const build = `cd ${dir} && npm ci && npm run build -w @bloom-exchange/core`;
  if (!existsSync(join(dir, "node_modules", "@bloom-exchange", "core", "package.json")) || !existsSync(join(dir, "node_modules", "zod")))
    throw new EnvError(`Bloom Exchange at ${dir} has no installed dependencies`, build);
  for (const m of ["firewall", "canonical", "types"]) {
    const built = join(dir, "packages", "core", "dist", `${m}.js`);
    if (!existsSync(built)) throw new EnvError(`Bloom Exchange's core is not built (no packages/core/dist/${m}.js): Scout loads core from there`, build);
    if (newer(join(dir, "packages", "core", "src", `${m}.ts`), built))
      throw new EnvError(`Bloom Exchange's built core is older than its source (packages/core/src/${m}.ts): the kit would test stale code`, build);
  }
  return { dir, ...provenance(dir) };
}
