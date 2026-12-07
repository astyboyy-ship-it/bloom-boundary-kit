import { readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, isAbsolute, join, relative } from "node:path";
import type { Client, Scope, SourceKind } from "./model.ts";

/**
 * Where agent, MCP, hook and policy configuration lives, and how it is read. Local files only; nothing is fetched.
 *
 * `.env` files are never opened: their presence is noted, nothing more. Environment templates (`.env.example` and
 * the like) are read, because they are meant to be committed. User-level files are read only with --include-user,
 * because a packet meant for someone else should not describe the developer's personal setup by default.
 */
export type Candidate = { path: string; kind: SourceKind; client: Client | null; scope: Scope };

export const MAX_BYTES = 1024 * 1024;

const ENV_FILE = /^\.env(?:\..+)?$|^.+\.env$|^\.envrc$/i;
const ENV_TEMPLATE = /(?:^|\.)(?:example|sample|template|dist|defaults)(?:\.env)?$/i;

/** True for a file this tool refuses to open: a `.env` file that is not a template. */
export const isEnvFile = (path: string): boolean => {
  const n = basename(path);
  return ENV_FILE.test(n) && !ENV_TEMPLATE.test(n);
};
export const isEnvTemplate = (path: string): boolean => ENV_FILE.test(basename(path)) && ENV_TEMPLATE.test(basename(path));

export type Where = { root: string; home: string; appData?: string; platform: NodeJS.Platform; includeUser: boolean };

export function candidates(w: Where): Candidate[] {
  const r = (...p: string[]) => join(w.root, ...p);
  const out: Candidate[] = [
    { path: r(".mcp.json"), kind: "mcp", client: "claude-code", scope: "shared" },
    { path: r(".claude", "settings.json"), kind: "claude-settings", client: "claude-code", scope: "shared" },
    { path: r(".claude", "settings.local.json"), kind: "claude-settings", client: "claude-code", scope: "local" },
    { path: r(".cursor", "mcp.json"), kind: "mcp", client: "cursor", scope: "shared" },
    { path: r(".cursor", "hooks.json"), kind: "cursor-hooks", client: "cursor", scope: "shared" },
    { path: r(".vscode", "mcp.json"), kind: "mcp", client: "vscode", scope: "shared" },
    { path: r("mcp.json"), kind: "mcp", client: "generic", scope: "shared" },
    { path: r("bloom.policy.json"), kind: "policy", client: null, scope: "shared" },
  ];
  let names: string[] = [];
  try {
    names = readdirSync(w.root);
  } catch {
    /* an unreadable root has no env files to list */
  }
  for (const n of names.sort()) {
    if (isEnvTemplate(n)) out.push({ path: r(n), kind: "env-template", client: null, scope: "shared" });
    else if (isEnvFile(n)) out.push({ path: r(n), kind: "env-file", client: null, scope: "local" });
  }
  if (w.includeUser) {
    const h = (...p: string[]) => join(w.home, ...p);
    out.push(
      { path: h(".claude", "settings.json"), kind: "claude-settings", client: "claude-code", scope: "user" },
      { path: h(".claude.json"), kind: "claude-user-state", client: "claude-code", scope: "user" },
      { path: h(".cursor", "mcp.json"), kind: "mcp", client: "cursor", scope: "user" },
      { path: h(".codeium", "windsurf", "mcp_config.json"), kind: "mcp", client: "windsurf", scope: "user" },
      { path: desktopConfig(w), kind: "mcp", client: "claude-desktop", scope: "user" },
      { path: managedSettings(w.platform), kind: "claude-settings", client: "claude-code", scope: "managed" },
    );
  }
  return out;
}

function desktopConfig(w: Where): string {
  if (w.platform === "win32") return join(w.appData ?? join(w.home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json");
  if (w.platform === "darwin") return join(w.home, "Library", "Application Support", "Claude", "claude_desktop_config.json");
  return join(w.home, ".config", "Claude", "claude_desktop_config.json");
}

function managedSettings(platform: NodeJS.Platform): string {
  if (platform === "win32") return "C:\\Program Files\\ClaudeCode\\managed-settings.json";
  if (platform === "darwin") return "/Library/Application Support/ClaudeCode/managed-settings.json";
  return "/etc/claude-code/managed-settings.json";
}

/** Guess what an explicitly named file (--config) holds from its name, then its content. */
export function kindOf(path: string, value: unknown): SourceKind | null {
  const n = basename(path).toLowerCase();
  if (isEnvTemplate(n)) return "env-template";
  if (n === ".claude.json") return "claude-user-state";
  if (n === "hooks.json") return "cursor-hooks";
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (o.schema === "bloom-boundary-policy/1") return "policy";
  if ("mcpServers" in o || "servers" in o) return "mcp";
  if ("hooks" in o || "permissions" in o || "enableAllProjectMcpServers" in o) return "claude-settings";
  return null;
}

/** File access, injected so tests can record every path opened. `exists` never opens the file. */
export type Reader = {
  exists(path: string): boolean;
  /** With `confine`, a file whose real path (after links) is outside that folder is not read. */
  read(path: string, maxBytes?: number, confine?: string): { text: string } | { missing: true } | { tooLarge: true } | { outside: true };
};

const within = (file: string, dir: string): boolean => {
  const rel = relative(dir, file);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
};

/** ~/.claude.json also holds per-project history, so it may be large; only its MCP entries are kept. */
export const USER_STATE_MAX_BYTES = 64 * 1024 * 1024;

export const fsReader: Reader = {
  exists(path) {
    try {
      return statSync(path).isFile();
    } catch {
      return false;
    }
  },
  read(path, maxBytes = MAX_BYTES, confine) {
    let size: number;
    try {
      const st = statSync(path);
      if (!st.isFile()) return { missing: true };
      size = st.size;
      // A workspace file linked to somewhere else (~/.claude.json, ~/.ssh/...) is not followed: a planted link
      // must not pull the scanning user's own files into what this tool reports.
      if (confine !== undefined && !within(realpathSync.native(path), realpathSync.native(confine))) return { outside: true };
    } catch {
      return { missing: true };
    }
    if (size > maxBytes) return { tooLarge: true };
    return { text: readFileSync(path, "utf8") };
  },
};

/** JSON with comments and trailing commas, as VS Code's and Cursor's config files allow. */
export function parseJsonc(text: string): unknown {
  let out = "";
  let i = 0;
  const s = text.replace(/^\uFEFF/, "");
  while (i < s.length) {
    const c = s[i];
    if (c === '"') {
      let j = i + 1;
      while (j < s.length && s[j] !== '"') j += s[j] === "\\" ? 2 : 1;
      out += s.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && s[i + 1] === "/") {
      while (i < s.length && s[i] !== "\n") i++;
    } else if (c === "/" && s[i + 1] === "*") {
      const end = s.indexOf("*/", i + 2);
      i = end < 0 ? s.length : end + 2;
    } else if (c === ",") {
      let j = i + 1;
      for (;;) {
        while (j < s.length && /\s/.test(s[j])) j++;
        if (s[j] === "/" && s[j + 1] === "/") while (j < s.length && s[j] !== "\n") j++;
        else if (s[j] === "/" && s[j + 1] === "*") j = s.indexOf("*/", j + 2) < 0 ? s.length : s.indexOf("*/", j + 2) + 2;
        else break;
      }
      if (s[j] !== "}" && s[j] !== "]") out += c;
      i++;
    } else {
      out += c;
      i++;
    }
  }
  return JSON.parse(out);
}

/** `KEY=value` lines of an environment template. Values stay in memory for classification only. */
export function parseEnvTemplate(text: string): { name: string; value: string; line: number }[] {
  const out: { name: string; value: string; line: number }[] = [];
  text.split(/\r?\n/).forEach((l, i) => {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$/.exec(l);
    if (!m) return;
    let v = m[2].trim();
    if (/^(['"]).*\1$/.test(v)) v = v.slice(1, -1);
    else v = v.replace(/\s+#.*$/, "");
    out.push({ name: m[1], value: v, line: i + 1 });
  });
  return out;
}
