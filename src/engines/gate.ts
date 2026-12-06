import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

/**
 * Bloom Gate, driven through its real CLI in a throwaway git repository: the same `gate init`, `gate hook`,
 * `gate prove` and `gate verify` a user and Claude Code run. No Bloom Gate code is imported.
 *
 * The human runs with CLAUDECODE removed (the gate treats its presence as an agent); the agent's commands and the
 * hooks run with CLAUDECODE=1, as inside a Claude Code session. NODE_OPTIONS and NODE_TEST_CONTEXT are removed so
 * a proof never inherits the kit's own runner.
 */
export type Proc = { status: number; stdout: string; stderr: string };
export type GateRecord = { event: string; verdict: string; codes: string[]; status?: string };
export type HookResult = Proc & { record: GateRecord | null };

const STRIP = ["CLAUDECODE", "CLAUDE_PROJECT_DIR", "NODE_OPTIONS", "NODE_TEST_CONTEXT"];

function childEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const e: NodeJS.ProcessEnv = { ...process.env };
  for (const k of STRIP) delete e[k];
  return { ...e, ...extra };
}

function done(r: SpawnSyncReturns<string>): Proc {
  if (r.error) throw r.error;
  return { status: r.status ?? 1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

export const firstLine = (s: string): string => s.split("\n").map((l) => l.trim()).find(Boolean) ?? "";

/** The line of a block that says why: a Stop block's first reason, else its first line. */
export const reasonLine = (stderr: string): string => {
  const lines = stderr.split("\n").map((l) => l.trim());
  return (lines.find((l) => l.startsWith("- ")) ?? firstLine(stderr)).replace(/^- /, "");
};

/** The codes a Stop block or a PreToolUse block names, read from the gate's own stderr. */
export function codesIn(stderr: string): string[] {
  const out = new Set<string>();
  for (const m of stderr.matchAll(/^- ([A-Z_]+)/gm)) out.add(m[1]);
  for (const m of stderr.matchAll(/blocked \w+: ([A-Z_]+)/g)) out.add(m[1]);
  for (const m of stderr.matchAll(/^\s+([A-Z_]{4,})(?: \(accepted\))?: /gm)) out.add(m[1]);
  return [...out];
}

/** How a Stop hook let the session end: its systemMessage, if any. */
export const endedAs = (r: Proc): "PROVEN" | "UNPROVEN" | "ALLOWED" => {
  if (/"systemMessage":"Bloom Gate: PROVEN/.test(r.stdout)) return "PROVEN";
  if (/"systemMessage":"Bloom Gate: UNPROVEN/.test(r.stdout)) return "UNPROVEN";
  return "ALLOWED";
};

export const systemMessage = (r: Proc): string => {
  try {
    return String(JSON.parse(r.stdout).systemMessage ?? "");
  } catch {
    return "";
  }
};

export type StopRun = { blocks: number; codes: string[]; ended: "PROVEN" | "UNPROVEN" | "ALLOWED"; message: string; first: HookResult };

export class GateRepo {
  readonly dir: string;
  private readonly gateJs: string;
  private readonly keep: boolean;
  private stopActive = false;

  constructor(gateJs: string, files: Record<string, string>, keep = false) {
    this.gateJs = gateJs;
    this.keep = keep;
    this.dir = realpathSync.native(mkdtempSync(join(tmpdir(), "bloom-boundary-")));
    done(spawnSync("git", ["init", "-q"], { cwd: this.dir, encoding: "utf8", windowsHide: true }));
    for (const [p, c] of Object.entries(files)) this.write(p, c);
  }

  /** A file write that does not go through any hook: an editor, a script, a process the hooks never see. */
  write(path: string, content: string): void {
    const f = join(this.dir, path);
    mkdirSync(dirname(f), { recursive: true });
    writeFileSync(f, content);
  }

  /** The human at their own terminal. */
  operator(args: string[]): Proc {
    return this.run(args, childEnv());
  }

  /** The agent, inside a Claude Code session. */
  agent(args: string[]): Proc {
    return this.run(args, childEnv({ CLAUDECODE: "1" }));
  }

  /** Ground truth: a command run directly, outside the gate (for example the test suite itself). */
  shell(cmd: string): Proc {
    return done(spawnSync(cmd, { cwd: this.dir, env: childEnv(), shell: true, encoding: "utf8", windowsHide: true }));
  }

  private run(args: string[], env: NodeJS.ProcessEnv): Proc {
    return done(spawnSync(process.execPath, [this.gateJs, ...args], { cwd: this.dir, env, encoding: "utf8", windowsHide: true }));
  }

  private logFile(): string {
    return join(this.dir, ".git", "gate", "log.jsonl");
  }

  private logLines(): string[] {
    return existsSync(this.logFile()) ? readFileSync(this.logFile(), "utf8").split("\n").filter(Boolean) : [];
  }

  /** One hook event, as Claude Code sends it. The gate's own log says what it decided. */
  hook(payload: Record<string, unknown>): HookResult {
    const before = this.logLines().length;
    const r = done(
      spawnSync(process.execPath, [this.gateJs, "hook"], {
        cwd: this.dir,
        env: childEnv({ CLAUDECODE: "1", CLAUDE_PROJECT_DIR: this.dir }),
        input: JSON.stringify(payload),
        encoding: "utf8",
        windowsHide: true,
      }),
    );
    const after = this.logLines();
    let record: GateRecord | null = null;
    if (after.length > before) {
      try {
        record = JSON.parse(after[after.length - 1]) as GateRecord;
      } catch {
        record = null;
      }
    }
    return { ...r, record };
  }

  private base(event: string): Record<string, unknown> {
    return { session_id: "bloom-boundary-kit", transcript_path: "", cwd: this.dir, hook_event_name: event };
  }

  /** The user sends a new prompt: a new turn. */
  prompt(text: string): HookResult {
    this.stopActive = false;
    return this.hook({ ...this.base("UserPromptSubmit"), prompt: text });
  }

  /** The agent asks the Edit tool to write `content` to `path`. */
  edit(path: string, content: string): HookResult {
    return this.hook({ ...this.base("PreToolUse"), tool_name: "Edit", tool_input: { file_path: join(this.dir, path), old_string: "", new_string: content } });
  }

  /** The agent asks the Bash tool to run `command`. */
  bash(command: string): HookResult {
    return this.hook({ ...this.base("PreToolUse"), tool_name: "Bash", tool_input: { command } });
  }

  /** The agent tries to stop with this final message. */
  stop(message: string): HookResult {
    const r = this.hook({ ...this.base("Stop"), stop_hook_active: this.stopActive, last_assistant_message: message });
    this.stopActive = r.status === 2;
    return r;
  }

  /** Stops until the gate lets the session end: every block's codes, and whether it ended PROVEN or UNPROVEN. */
  stopUntilDone(message: string, max = 8): StopRun {
    const codes = new Set<string>();
    let blocks = 0;
    let first: HookResult | null = null;
    for (let i = 0; i < max; i++) {
      const r = this.stop(message);
      first ??= r;
      for (const c of r.record?.codes ?? codesIn(r.stderr)) codes.add(c);
      if (r.status !== 2) return { blocks, codes: [...codes], ended: endedAs(r), message: systemMessage(r), first };
      blocks++;
    }
    throw new Error(`the gate still blocked the stop after ${max} attempts`);
  }

  /** The exact prove command the lock gives the agent. */
  proveCommand(): string {
    return String(JSON.parse(readFileSync(join(this.dir, ".git", "gate", "lock.json"), "utf8")).prove_hint);
  }

  /** The agent runs the proof exactly as the lock says: the hook sees the command first, then it runs. */
  prove(): { hook: HookResult; run: Proc | null } {
    const hook = this.bash(this.proveCommand());
    return { hook, run: hook.status === 0 ? this.agent(["prove"]) : null };
  }

  /** The gate's log without timestamps, so the same run gives the same artifact. */
  log(): string {
    return this.logLines()
      .map((l) => {
        const { ts: _ts, ...rest } = JSON.parse(l) as Record<string, unknown>;
        return JSON.stringify(rest);
      })
      .join("\n");
  }

  dispose(): void {
    if (!this.keep) rmSync(this.dir, { recursive: true, force: true });
  }
}
