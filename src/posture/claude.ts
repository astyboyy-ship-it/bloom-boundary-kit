import { GATING_ORDER, type Gating, type Scope } from "./model.ts";

/**
 * Claude Code's permission semantics, from its documentation (settings, permissions, hooks, sandboxing and MCP
 * pages, read 2026-12-07). Configured behavior only; nothing here observes a session.
 *
 * - Rules are `Tool` or `Tool(specifier)`; deny is checked first, then ask, then allow, and lists merge across
 *   settings files.
 * - Reads inside the working directory need no approval; Bash, file edits, WebFetch, WebSearch and MCP tools do.
 * - `bypassPermissions` and `auto` set in project or local settings do not take effect.
 * - `dontAsk` refuses what is not pre-approved.
 * - A hook that crashes or times out does not block the call.
 * - The sandbox restricts Bash; on native Windows commands run unsandboxed.
 */
export type Perms = {
  allow: string[];
  ask: string[];
  deny: string[];
  modes: { mode: string; scope: Scope }[];
  disableBypass: boolean;
  sandbox: boolean;
  enableAllProject: Scope[];
  enabledMcpjson: string[];
  disabledMcpjson: string[];
};

export const emptyPerms = (): Perms => ({ allow: [], ask: [], deny: [], modes: [], disableBypass: false, sandbox: false, enableAllProject: [], enabledMcpjson: [], disabledMcpjson: [] });

const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

export function mergeSettings(into: Perms, s: Record<string, unknown>, scope: Scope): void {
  const p = isObj(s.permissions) ? s.permissions : {};
  into.allow.push(...strs(p.allow));
  into.ask.push(...strs(p.ask));
  into.deny.push(...strs(p.deny));
  if (typeof p.defaultMode === "string") into.modes.push({ mode: p.defaultMode === "manual" ? "default" : p.defaultMode, scope });
  if (p.disableBypassPermissionsMode === "disable") into.disableBypass = true;
  if (isObj(s.sandbox) && s.sandbox.enabled === true) into.sandbox = true;
  if (s.enableAllProjectMcpServers === true) into.enableAllProject.push(scope);
  into.enabledMcpjson.push(...strs(s.enabledMcpjsonServers));
  into.disabledMcpjson.push(...strs(s.disabledMcpjsonServers));
}

const PRECEDENCE: Scope[] = ["managed", "local", "shared", "user"];
const PROJECT_IGNORED = new Set(["bypassPermissions", "auto"]);

/** The mode in force: the highest-precedence file's, skipping the modes Claude Code ignores in project files. */
export function effectiveMode(p: Perms): { mode: string; scope: Scope | null } {
  for (const scope of PRECEDENCE)
    for (const m of p.modes) if (m.scope === scope && !(PROJECT_IGNORED.has(m.mode) && (scope === "shared" || scope === "local"))) return m;
  return { mode: "default", scope: null };
}

export function parseRule(rule: string): { tool: string; spec: string | null } {
  const m = /^([A-Za-z0-9_*-]+)\((.*)\)$/.exec(rule.trim());
  return m ? { tool: m[1], spec: m[2] } : { tool: rule.trim(), spec: null };
}

const WILDCARD_ONLY = /^(?:\*|:\*|\s*\*\s*)$/;
// With any arguments, these run arbitrary code or open a shell.
const EXEC_PROGRAMS = new Set(["python", "python3", "py", "node", "deno", "bun", "npx", "bunx", "sh", "bash", "zsh", "fish", "pwsh", "powershell", "cmd", "eval", "exec", "env", "xargs", "sudo", "docker", "invoke-expression", "iex"]);
// With any arguments, these send data off the machine, can read local files to send (curl -d @.env), and bring
// untrusted content back. The cloud and forge CLIs also change remote state.
const NET_PROGRAMS = new Set(["curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "ftp", "telnet", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"]);
const REMOTE_WRITE_PROGRAMS = new Set(["gh", "aws", "gcloud", "az", "kubectl"]);

/**
 * What an allow rule pre-approves: a whole tool ("wholesale"), arbitrary code ("exec"), a network path ("net", or
 * "net-write" for CLIs that also change remote state), or nothing broad (null).
 */
export function allowKind(tool: string, rule: string): "wholesale" | "exec" | "net" | "net-write" | null {
  const { tool: t, spec } = parseRule(rule);
  if (t !== tool) return null;
  if (spec === null || WILDCARD_ONLY.test(spec)) return "wholesale";
  if (tool === "WebFetch") return /^domain:\*$/.test(spec) ? "wholesale" : null;
  if ((tool === "Bash" || tool === "PowerShell") && spec.includes("*")) {
    const words = spec.replace(/:\*$/, " *").trim().split(/\s+/);
    const first = words[0].toLowerCase();
    if (EXEC_PROGRAMS.has(first)) return "exec";
    if (NET_PROGRAMS.has(first)) return "net";
    if (REMOTE_WRITE_PROGRAMS.has(first) || (first === "git" && words[1] === "push")) return "net-write";
  }
  return null;
}

export const isBroadAllow = (tool: string, rule: string): boolean => allowKind(tool, rule) !== null;

/** A rule that makes the whole tool ungated: wholesale, or any code at all. Network rules are their own paths. */
export const broadAllow = (tool: string, rules: string[]): string | null => rules.find((r) => ["wholesale", "exec"].includes(allowKind(tool, r) ?? "")) ?? null;

/** Is the tool denied outright? A deny rule wins over every allow rule. */
export const deniedOutright = (tool: string, deny: string[]): boolean => denied(tool, deny) !== null;

const denied = (tool: string, deny: string[]): string | null => deny.find((r) => parseRule(r).tool === tool && parseRule(r).spec === null) ?? null;

/** Gating of a built-in tool. Edit covers Write; Bash, when PowerShell rules exist, also covers PowerShell. */
export function builtinGating(tool: string, p: Perms): { gating: Gating; basis: string } {
  const { mode } = effectiveMode(p);
  const d = denied(tool, p.deny);
  if (d) return { gating: "denied", basis: `deny rule ${d}` };
  let g: { gating: Gating; basis: string };
  const allow = broadAllow(tool, p.allow);
  if (mode === "bypassPermissions") g = { gating: "none", basis: "bypassPermissions mode (user or managed settings)" };
  else if (allow) g = { gating: "none", basis: `allow rule ${allow}` };
  else if (tool === "Read") g = { gating: "none", basis: "reads inside the working directory need no approval" };
  else if (mode === "dontAsk") g = p.allow.some((r) => parseRule(r).tool === tool) ? { gating: "approval", basis: "dontAsk mode: only the pre-approved forms run" } : { gating: "denied", basis: "dontAsk mode refuses what is not pre-approved" };
  else if (tool === "Edit" && mode === "acceptEdits") g = { gating: "none", basis: "acceptEdits mode" };
  else g = { gating: "approval", basis: `${mode} mode asks before each call` };
  if (tool === "Bash" && p.sandbox && (g.gating === "none" || g.gating === "approval")) return { gating: "sandboxed", basis: `${g.basis}; sandbox.enabled (configured; native Windows runs commands unsandboxed)` };
  return g;
}

export const weakest = <T extends { gating: Gating }>(a: T, b: T): T => (GATING_ORDER[b.gating] < GATING_ORDER[a.gating] ? b : a);

/** Gating of an MCP server's tools in Claude Code. A rule naming any one of its tools counts as pre-approving it. */
export function mcpGating(name: string, p: Perms, fromProjectFile: boolean): { gating: Gating; basis: string } {
  const { mode } = effectiveMode(p);
  const prefix = `mcp__${name}`;
  const d = p.deny.find((r) => r === "mcp__*" || r === prefix || r === `${prefix}__*`);
  if (d) return { gating: "denied", basis: `deny rule ${d}` };
  if (fromProjectFile && p.disabledMcpjson.includes(name)) return { gating: "denied", basis: "disabledMcpjsonServers" };
  if (mode === "bypassPermissions") return { gating: "none", basis: "bypassPermissions mode (user or managed settings)" };
  const a = p.allow.find((r) => r === prefix || r.startsWith(`${prefix}__`));
  if (a) return { gating: "none", basis: `allow rule ${a}` };
  if (mode === "dontAsk") return { gating: "denied", basis: "dontAsk mode refuses what is not pre-approved" };
  return { gating: "approval", basis: `${mode} mode asks before each MCP tool call` };
}

function globRe(spec: string): RegExp | null {
  let s = spec.trim();
  if (s.startsWith("//") || s.startsWith("~/")) return null; // absolute or home paths: not the project's .env
  s = s.replace(/^\.?\//, "");
  const body = s
    .split(/(\*\*\/|\*\*|\*|\?)/)
    .map((t) => (t === "**/" ? "(?:.*/)?" : t === "**" ? ".*" : t === "*" ? "[^/]*" : t === "?" ? "[^/]" : t.replace(/[.+^${}()|[\]\\]/g, "\\$&")))
    .join("");
  return new RegExp(`^${body}$`);
}

/** How much of the project's .env files the Read deny rules cover: .env, .env.local and a nested config/.env. */
export function envDenyCoverage(deny: string[]): "full" | "partial" | "none" {
  if (denied("Read", deny)) return "full";
  const res = deny.map(parseRule).filter((r) => r.tool === "Read" && r.spec !== null).map((r) => globRe(r.spec as string)).filter((r): r is RegExp => r !== null);
  const probes = [".env", ".env.local", "config/.env"];
  const hit = probes.filter((p) => res.some((re) => re.test(p))).length;
  return hit === probes.length ? "full" : hit ? "partial" : "none";
}

/** Settings keys that make Claude Code run a command; the first five handle credentials. */
export const HELPER_KEYS = ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper", "statusLine", "fileSuggestion", "processWrapper", "policyHelper"] as const;
export const CREDENTIAL_HELPERS = new Set(["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper"]);

export function helperCommand(v: unknown): string | null {
  if (typeof v === "string" && v.trim()) return v;
  if (isObj(v)) {
    if (typeof v.command === "string" && v.command.trim()) return v.command;
    if (typeof v.path === "string" && v.path.trim()) return v.path;
  }
  return null;
}

/** Bloom Gate's own hook command, as `gate hooks` writes it. */
export const isBloomGateHook = (command: string): boolean => /gate\.js["']?\s+hook\b|bloom-gate[\\/].*\bhook\b/i.test(command);
