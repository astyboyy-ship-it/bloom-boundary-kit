import { basename } from "node:path";
import { CAPS, type Cap, type Pin } from "./model.ts";

/**
 * What a server can do, without running it. Listing an MCP server's tools means starting it (running its code,
 * often reaching the network), so this never introspects. In order of precedence a server's capabilities come
 * from the policy's declaration, from this table of known servers, from its transport (a remote server is egress
 * and untrusted input by definition), or are assumed to be everything, which the gate reports until declared.
 */
type Known = { caps: Cap[]; credentials?: boolean };

const GITHUB: Known = { caps: ["read", "write", "egress", "untrusted_input"], credentials: true };
const STRIPE: Known = { caps: ["read", "write", "egress", "spend"], credentials: true };
const BROWSER: Known = { caps: ["egress", "untrusted_input"] };

/** Package or image names (version stripped, lower case). A snapshot of well-known servers, not an endorsement. */
export const KNOWN_PACKAGES: Record<string, Known> = {
  "@modelcontextprotocol/server-filesystem": { caps: ["read", "write", "secrets"] },
  "@modelcontextprotocol/server-memory": { caps: ["read", "write"] },
  "@modelcontextprotocol/server-github": GITHUB,
  "@modelcontextprotocol/server-gitlab": GITHUB,
  "ghcr.io/github/github-mcp-server": GITHUB,
  "@modelcontextprotocol/server-slack": { caps: ["read", "write", "egress", "untrusted_input"], credentials: true },
  "@modelcontextprotocol/server-gdrive": { caps: ["read", "egress", "untrusted_input"], credentials: true },
  "@modelcontextprotocol/server-brave-search": { caps: ["egress", "untrusted_input"], credentials: true },
  "@modelcontextprotocol/server-fetch": BROWSER,
  "mcp-server-fetch": BROWSER,
  "@modelcontextprotocol/server-puppeteer": BROWSER,
  "@playwright/mcp": BROWSER,
  "@modelcontextprotocol/server-postgres": { caps: ["read"], credentials: true },
  "mcp-server-sqlite": { caps: ["read", "write"] },
  "mcp-server-git": { caps: ["read", "write"] },
  "@modelcontextprotocol/server-sequential-thinking": { caps: [] },
  "@modelcontextprotocol/server-everything": { caps: [] },
  "mcp-server-time": { caps: [] },
  "@stripe/mcp": STRIPE,
};

export const KNOWN_HOSTS: Record<string, Known> = {
  "api.githubcopilot.com": GITHUB,
  "mcp.stripe.com": STRIPE,
};

/** Unknown local code can do anything the user can; an unknown remote server cannot touch this machine. */
export const ASSUMED_LOCAL: Cap[] = [...CAPS];
export const ASSUMED_REMOTE: Cap[] = ["read", "write", "egress", "spend", "untrusted_input"];
export const REMOTE_FLOOR: Cap[] = ["egress", "untrusted_input"];

/** Every class a capability reaches: a shell reaches all of them. */
export const reach = (caps: readonly Cap[]): Set<Cap> => new Set<Cap>(caps.includes("exec") ? CAPS : caps);

export type Launch = { program: string; package?: string; pin: Pin; shellWrapped: boolean; envFile: boolean };

const program = (command: string): string =>
  basename(command.replace(/\\/g, "/"))
    .toLowerCase()
    .replace(/\.(cmd|exe|bat|ps1)$/, "");

const SHELLS = new Set(["sh", "bash", "zsh", "fish", "dash", "cmd", "powershell", "pwsh"]);
const INTERPRETERS = new Set(["node", "python", "python3", "py", "deno", "bun", "tsx", "ts-node", "ruby", "java"]);
// Docker and podman flags that take a value, so the image is the first argument after them.
const DOCKER_VALUED = new Set(["-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--net", "--mount", "-w", "--workdir", "--entrypoint", "-u", "--user", "--platform", "-l", "--label", "--cpus", "-m", "--memory", "--add-host", "--cap-add", "--cap-drop", "--pull", "--restart", "-h", "--hostname", "--device", "--env-file", "--security-opt", "--tmpfs", "--ulimit"]);

const EXACT_VERSION = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const COMMIT = /[#@]([0-9a-f]{40})$/;

function npmSpec(spec: string): { name: string; pin: Pin } {
  if (/^(?:\.{0,2}\/|[A-Za-z]:[\\/]|file:)/.test(spec)) return { name: spec, pin: "local" };
  if (COMMIT.test(spec)) return { name: spec.replace(COMMIT, ""), pin: "digest" };
  const at = spec.lastIndexOf("@");
  if (at > 0) {
    const name = spec.slice(0, at);
    return { name: name.toLowerCase(), pin: EXACT_VERSION.test(spec.slice(at + 1)) ? "version" : "none" };
  }
  return { name: spec.toLowerCase(), pin: "none" };
}

function pySpec(spec: string): { name: string; pin: Pin } {
  if (COMMIT.test(spec)) return { name: spec.replace(COMMIT, ""), pin: "digest" };
  const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(==|@)\s*(.+)$/.exec(spec);
  if (m) return { name: m[1].toLowerCase().replace(/_/g, "-"), pin: EXACT_VERSION.test(m[3]) ? "version" : "none" };
  return { name: spec.toLowerCase().replace(/_/g, "-"), pin: "none" };
}

function imageSpec(spec: string): { name: string; pin: Pin } {
  if (spec.includes("@sha256:")) return { name: spec.split("@")[0].toLowerCase(), pin: "digest" };
  const slash = spec.lastIndexOf("/");
  const colon = spec.lastIndexOf(":");
  if (colon > slash) {
    const tag = spec.slice(colon + 1);
    return { name: spec.slice(0, colon).toLowerCase(), pin: tag === "latest" ? "none" : "tag" };
  }
  return { name: spec.toLowerCase(), pin: "none" };
}

/** First argument that is not a flag, skipping the values of the flags named in `valued`. */
function firstPositional(args: string[], valued: Set<string>, from = 0): number {
  for (let i = from; i < args.length; i++) {
    const a = args[i];
    if (a === "--") return i + 1 < args.length ? i + 1 : -1;
    if (a.startsWith("-")) {
      if (valued.has(a)) i++;
      continue;
    }
    return i;
  }
  return -1;
}

/** Splits a command line into words, keeping quoted words whole: `"C:/Program Files/node.exe" "a b.js" hook`. */
export function splitCommand(s: string): string[] {
  const out: string[] = [];
  for (const m of s.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

/** How a stdio server is started: the runner, the package it fetches and whether that is pinned. */
export function launchOf(command: string, argsIn: string[]): Launch {
  let cmd = command.trim();
  let args = argsIn;
  if (!args.length && (/^["']/.test(cmd) || (/\s/.test(cmd) && !/^[A-Za-z]:\\|^\//.test(cmd)))) {
    const parts = splitCommand(cmd);
    cmd = parts[0] ?? cmd;
    args = parts.slice(1);
  }
  const prog = program(cmd);
  const envFile = args.some((a) => a === "--env-file" || a.startsWith("--env-file="));
  const base: Launch = { program: prog, pin: "unknown", shellWrapped: false, envFile };

  if (SHELLS.has(prog) && args.some((a) => /^(?:-c|\/c|-command|-encodedcommand)$/i.test(a))) return { ...base, shellWrapped: true };

  const take = (i: number, parse: (s: string) => { name: string; pin: Pin }): Launch => {
    if (i < 0) return base;
    const p = parse(args[i]);
    return { ...base, package: p.pin === "local" ? undefined : p.name, pin: p.pin };
  };
  if (prog === "npx" || prog === "bunx") {
    const pkgFlag = args.findIndex((a) => a === "-p" || a === "--package");
    if (pkgFlag >= 0 && args[pkgFlag + 1]) return take(pkgFlag + 1, npmSpec);
    const eq = args.find((a) => a.startsWith("--package="));
    if (eq) return { ...base, package: npmSpec(eq.slice(10)).name, pin: npmSpec(eq.slice(10)).pin };
    return take(firstPositional(args, new Set(["-p", "--package", "-c", "--call"])), npmSpec);
  }
  if ((prog === "pnpm" || prog === "yarn") && args[0] === "dlx") return take(firstPositional(args, new Set(), 1), npmSpec);
  if (prog === "npm" && (args[0] === "exec" || args[0] === "x")) return take(firstPositional(args, new Set(["-p", "--package"]), 1), npmSpec);
  if (prog === "uvx" || (prog === "pipx" && args[0] === "run")) {
    const from = args.indexOf("--from");
    if (from >= 0 && args[from + 1]) return take(from + 1, pySpec);
    return take(firstPositional(args, new Set(["--with", "--python", "-p", "--from", "--index", "--index-url"]), prog === "pipx" ? 1 : 0), pySpec);
  }
  if ((prog === "docker" || prog === "podman") && args.includes("run")) return take(firstPositional(args, DOCKER_VALUED, args.indexOf("run") + 1), imageSpec);
  if (INTERPRETERS.has(prog)) {
    const i = firstPositional(args, new Set(["-m", "-r", "--require", "--import"]));
    if (args.includes("-m")) return { ...base, package: args[args.indexOf("-m") + 1]?.toLowerCase(), pin: "unknown" };
    return i >= 0 ? { ...base, pin: "local" } : base;
  }
  if (/^(?:\.{0,2}\/|[A-Za-z]:[\\/])/.test(cmd)) return { ...base, pin: "local" };
  return base;
}

/** `*.example.com` matches any subdomain; anything else matches exactly. Hosts compare in lower case. */
export const hostTrusted = (host: string, trusted: string[]): boolean =>
  trusted.some((t) => {
    const p = t.toLowerCase();
    return p.startsWith("*.") ? host.endsWith(p.slice(1)) : host === p;
  });

export const isLoopback = (host: string): boolean => host === "localhost" || host === "[::1]" || host === "::1" || /^127\./.test(host);
