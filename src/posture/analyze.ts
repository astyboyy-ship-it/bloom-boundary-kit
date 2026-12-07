import { resolve } from "node:path";
import type { Redactor } from "../privacy.ts";
import { ASSUMED_LOCAL, ASSUMED_REMOTE, KNOWN_HOSTS, KNOWN_PACKAGES, REMOTE_FLOOR, hostTrusted, isLoopback, launchOf, reach } from "./capabilities.ts";
import { CREDENTIAL_HELPERS, HELPER_KEYS, allowKind, builtinGating, deniedOutright, effectiveMode, emptyPerms, envDenyCoverage, helperCommand, isBloomGateHook, mcpGating, mergeSettings, weakest, type Perms } from "./claude.ts";
import { USER_STATE_MAX_BYTES, candidates, isEnvFile, isEnvTemplate, kindOf, parseEnvTemplate, parseJsonc, type Candidate, type Reader, type Where } from "./discover.ts";
import { GATING_ORDER, type Cap, type Client, type Combo, type Control, type ControlStatus, type Entity, type Finding, type Gating, type Leg, type Scope, type Severity, type Source } from "./model.ts";
import type { Policy } from "./policy.ts";
import { hashOf, shortDigest } from "./proof.ts";
import { classify, isSecretName, looksLikeToken, refsIn, secretArgs } from "./secrets.ts";

export type AnalyzeInput = {
  where: Where;
  /** Files named with --config, absolute. */
  configs: string[];
  policy: Policy | null;
  read: Reader;
  red: Redactor;
  /** .env files git tracks in the workspace, by name. */
  trackedEnvFiles: string[];
};

export type Analysis = {
  sources: Source[];
  inventory: Entity[];
  controls: Control[];
  combos: Combo[];
  findings: Finding[];
  /** Literal secret values seen in configs. In memory only: the leak firewall checks no output contains one. */
  canaries: string[];
};

export class ConfigRefused extends Error {}

/** A finding whose digest covers its code, subject and evidence: what an approval must name. */
export const makeFinding = (code: string, severity: Severity, subject: string, message: string, fix: string, evidence: unknown): Finding => ({ code, severity, subject, message, fix, digest: hashOf({ code, subject, evidence }), blocking: false });

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const SECRET = "<SECRET>";

type ServerDef = { client: Client; scope: Scope; source: string; name: string; def: Record<string, unknown>; projectFile: boolean };
type Hook = { client: Client; scope: Scope; source: string; event: string; matcher: string; handler: Record<string, unknown> };

/** Severity of a toxic combination by its status. */
const COMBO_SEVERITY: Record<ControlStatus, Severity | null> = { UNENFORCED: "critical", PARTIAL: "medium", ENFORCED: null };

export function analyze(inp: AnalyzeInput): Analysis {
  const { red, read, policy } = inp;
  const sources: Source[] = [];
  const findings: Finding[] = [];
  const canaries = new Set<string>();
  const show = (p: string) => red.text(p).replace(/\\/g, "/");
  const norm = (s: string) => {
    const r = red.text(s);
    return r === s ? s : r.replace(/\\/g, "/");
  };
  const add = (code: string, severity: Severity, subject: string, message: string, fix: string, evidence: unknown) => findings.push(makeFinding(code, severity, subject, message, fix, evidence));

  /** A copy of a definition with machine paths redacted and literal secrets replaced, for digests and drift. */
  const scrub = (v: unknown, key = ""): unknown => {
    if (typeof v === "string") {
      if (looksLikeToken(v) || classify(key, v) === "literal-secret") return SECRET;
      if (key === "url")
        try {
          const u = new URL(v);
          for (const [k, x] of [...u.searchParams]) if (classify(k, x) === "literal-secret") u.searchParams.set(k, SECRET);
          return norm(u.toString());
        } catch {
          return norm(v);
        }
      return norm(v);
    }
    if (Array.isArray(v)) {
      const hide = key === "args" && v.every((x) => typeof x === "string") ? new Set(secretArgs(v as string[]).map((s) => s.index)) : new Set<number>();
      return v.map((x, i) => (hide.has(i) ? SECRET : scrub(x, key)));
    }
    if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, scrub(x, k)]));
    return v;
  };

  const perms: Perms = emptyPerms();
  let claudeSeen = false;
  let powershellRules = false;
  const servers: ServerDef[] = [];
  const hooks: Hook[] = [];
  const helpers: { scope: Scope; source: string; key: string; command: string }[] = [];

  const explicit: Candidate[] = inp.configs.map((path) => {
    if (isEnvFile(path)) throw new ConfigRefused(`--config ${show(path)}: .env files are never opened (they hold live secrets); name a template such as .env.example instead`);
    return { path, kind: isEnvTemplate(path) ? "env-template" : "mcp", client: null, scope: "shared" };
  });
  const seen = new Set<string>();
  const rootKey = (p: string) => {
    const r = resolve(p).replace(/\\/g, "/");
    return inp.where.platform === "win32" ? r.toLowerCase() : r;
  };
  const defaults = candidates(inp.where);

  for (const [i, c0] of [...defaults, ...explicit].entries()) {
    const isExplicit = i >= defaults.length && c0.kind !== "env-template";
    const key = rootKey(c0.path);
    if (seen.has(key)) continue;
    let c = c0;
    const at = show(c.path);
    if (c.kind === "env-file") {
      if (!read.exists(c.path)) continue;
      seen.add(key);
      sources.push({ path: at, kind: c.kind, client: null, scope: c.scope, status: "present-not-opened" });
      const name = at.split("/").pop() as string;
      add("ENV_FILE_PRESENT", "info", at, `${name} exists; it was not opened.`, "Keep it out of version control and deny the agent's reads of it.", { at });
      if (inp.trackedEnvFiles.includes(name)) add("ENV_FILE_TRACKED", "critical", at, `${name} is tracked by git: whatever it holds is in the repository's history.`, "git rm --cached it, add it to .gitignore and rotate every value it held.", { at });
      continue;
    }
    const workspaceFile = i < defaults.length && (c.scope === "shared" || c.scope === "local");
    const r = read.read(c.path, c.kind === "claude-user-state" ? USER_STATE_MAX_BYTES : undefined, workspaceFile ? inp.where.root : undefined);
    if ("missing" in r) continue;
    seen.add(key);
    if ("outside" in r) {
      sources.push({ path: at, kind: c.kind, client: c.client, scope: c.scope, status: "outside-workspace" });
      add("CONFIG_UNPARSEABLE", "high", at, "The file is a link to somewhere outside the workspace, so it was not followed or assessed.", "Replace the link with the file itself, or name the target with --config if you mean to include it.", { at, reason: "outside-workspace" });
      continue;
    }
    if ("tooLarge" in r) {
      sources.push({ path: at, kind: c.kind, client: c.client, scope: c.scope, status: "too-large" });
      add("CONFIG_UNPARSEABLE", "high", at, "The file is larger than this tool reads, so its contents were not assessed.", "Trim the file, or check it by hand.", { at, reason: "too-large" });
      continue;
    }
    if (c.kind === "env-template") {
      sources.push({ path: at, kind: "env-template", client: null, scope: c.scope, status: "parsed" });
      for (const { name, value, line } of parseEnvTemplate(r.text))
        if (classify(name, value) === "literal-secret") {
          canaries.add(value);
          add("SECRET_IN_TEMPLATE", "critical", `${at}:${line}`, `${name} in a committed template holds what looks like a real credential (value withheld).`, "Replace it with a placeholder and rotate the credential.", { at, name, line });
        }
      continue;
    }
    let value: unknown;
    try {
      value = parseJsonc(r.text);
    } catch {
      sources.push({ path: at, kind: c.kind, client: c.client, scope: c.scope, status: "unparseable" });
      add("CONFIG_UNPARSEABLE", "high", at, "The file is not valid JSON, so it could not be assessed. A client may also fail to load it.", "Fix the syntax and run the check again.", { at });
      continue;
    }
    if (isExplicit) {
      const kind = kindOf(c.path, value);
      if (!kind) {
        sources.push({ path: at, kind: "mcp", client: null, scope: c.scope, status: "unparseable" });
        add("CONFIG_UNPARSEABLE", "high", at, "The file holds no MCP servers, hooks, permissions or policy this tool recognizes.", "Name an MCP, Claude Code settings or Cursor hooks file.", { at, reason: "unknown-kind" });
        continue;
      }
      const n = at.split("/").pop() as string;
      const client: Client = n === ".mcp.json" || kind === "claude-settings" || kind === "claude-user-state" ? "claude-code" : n === "claude_desktop_config.json" ? "claude-desktop" : n === "mcp_config.json" ? "windsurf" : kind === "cursor-hooks" ? "cursor" : "generic";
      c = { ...c, kind, client };
    }
    sources.push({ path: at, kind: c.kind, client: c.client, scope: c.scope, status: "parsed" });
    if (!isObj(value)) continue;
    const client = c.client ?? "generic";

    if (c.kind === "policy") continue; // loaded by the CLI before the analysis; listed here as a source
    if (c.kind === "claude-settings") {
      claudeSeen = true;
      mergeSettings(perms, value, c.scope);
      if (JSON.stringify(value.permissions ?? {}).includes("PowerShell(")) powershellRules = true;
      if (isObj(value.hooks))
        for (const [event, groups] of Object.entries(value.hooks))
          for (const g of Array.isArray(groups) ? groups : [])
            for (const h of isObj(g) && Array.isArray(g.hooks) ? g.hooks : [])
              if (isObj(h)) hooks.push({ client: "claude-code", scope: c.scope, source: at, event, matcher: typeof g.matcher === "string" ? g.matcher : "*", handler: h });
      for (const k of HELPER_KEYS) {
        const cmd = helperCommand(value[k]);
        if (cmd) helpers.push({ scope: c.scope, source: at, key: k, command: cmd });
      }
      if (isObj(value.env))
        for (const [k, v] of Object.entries(value.env))
          if (typeof v === "string" && classify(k, v) === "literal-secret") {
            canaries.add(v);
            add("INLINE_SECRET", "critical", `settings:${at}`, `env.${k} sets a literal credential for every session, tool and command (value withheld).`, "Remove it from the settings file, rotate it, and supply it from a secret store or the shell.", { at, field: `env.${k}` });
          }
    } else if (c.kind === "claude-user-state") {
      claudeSeen = true;
      const add2 = (m: unknown, scope: Scope) => {
        if (isObj(m)) for (const [name, def] of Object.entries(m)) if (isObj(def)) servers.push({ client: "claude-code", scope, source: at, name, def, projectFile: false });
      };
      add2(value.mcpServers, "user");
      if (isObj(value.projects)) for (const [p, proj] of Object.entries(value.projects)) if (rootKey(p) === rootKey(inp.where.root) && isObj(proj)) add2(proj.mcpServers, "local");
    } else if (c.kind === "cursor-hooks") {
      if (isObj(value.hooks))
        for (const [event, list] of Object.entries(value.hooks))
          for (const h of Array.isArray(list) ? list : []) if (isObj(h)) hooks.push({ client, scope: c.scope, source: at, event, matcher: "*", handler: { type: "command", ...h } });
    } else if (c.kind === "mcp") {
      if (client === "claude-code") claudeSeen = true;
      const m = isObj(value.mcpServers) ? value.mcpServers : isObj(value.servers) ? value.servers : null;
      if (m) for (const [name, def] of Object.entries(m)) if (isObj(def)) servers.push({ client, scope: c.scope, source: at, name, def, projectFile: client === "claude-code" && c.scope === "shared" });
    }
  }

  const inventory: Entity[] = [];
  const ids = new Set<string>();
  const uniq = (id: string, scope: Scope) => {
    let out = id;
    for (let n = 2; ids.has(out); n++) out = `${id}#${scope}${n > 2 ? n - 1 : ""}`;
    ids.add(out);
    return out;
  };

  // ---- MCP servers ----
  for (const s of servers) {
    const d = s.def;
    const subject = uniq(`mcp:${s.client}:${s.name}`, s.scope);
    const type = typeof d.type === "string" ? d.type.toLowerCase() : "";
    const remote = typeof d.url === "string" || ["http", "streamable-http", "sse", "ws"].includes(type);
    const transport = remote ? (type === "sse" ? "sse" : type === "ws" ? "ws" : "http") : "stdio";
    const envRefs = new Set<string>();
    let holds = false;
    const secretField = (field: string, value: string) => {
      canaries.add(value);
      add("INLINE_SECRET", "critical", subject, `${field} holds a literal credential (value withheld).`, "Replace it with a reference such as ${NAME}, keep the value in the environment or a secret store, and rotate it: it has been in this file.", { field, def: hashOf(scrub(d)) });
    };
    for (const field of ["env", "headers"] as const) {
      const m = d[field];
      if (!isObj(m)) continue;
      for (const [k, v] of Object.entries(m)) {
        if (typeof v !== "string") continue;
        const refs = refsIn(v);
        refs.forEach((x) => envRefs.add(x));
        const cls = classify(k, v);
        if (cls === "literal-secret") secretField(`${field}.${k}`, v);
        if (isSecretName(k) || refs.some(isSecretName) || cls === "literal-secret") holds = true;
      }
    }
    const args = Array.isArray(d.args) ? d.args.filter((a): a is string => typeof a === "string") : [];
    for (const a of args) refsIn(a).forEach((x) => envRefs.add(x));
    for (const { index, flag } of secretArgs(args)) {
      secretField(`args[${index}] (${flag})`, args[index]);
      holds = true;
    }
    const command = typeof d.command === "string" ? d.command : "";
    if (looksLikeToken(command)) secretField("command", command);
    let host: string | undefined;
    if (typeof d.url === "string") {
      refsIn(d.url).forEach((x) => envRefs.add(x));
      if (looksLikeToken(d.url)) secretField("url", d.url);
      try {
        const u = new URL(d.url);
        host = u.hostname.toLowerCase();
        for (const [k, v] of u.searchParams) if (classify(k, v) === "literal-secret") secretField(`url query ${k}`, v);
        if (u.protocol === "http:" && !isLoopback(host)) add("INSECURE_TRANSPORT", "critical", subject, `Talks to ${host} over plain http: every tool argument and result crosses the network unencrypted.`, "Use https.", { host });
      } catch {
        host = "(templated)";
      }
    }
    if ([...envRefs].some(isSecretName)) holds = true;
    if (typeof d.envFile === "string") {
      holds = true;
      add("BROAD_ENV_PASSTHROUGH", "high", subject, "envFile hands the server every variable in that file, not the ones it needs.", "List the variables it needs under env, each as a reference.", { def: hashOf(scrub(d)) });
    }
    const launch = remote ? null : launchOf(command, args);
    if (launch?.envFile) {
      holds = true;
      add("BROAD_ENV_PASSTHROUGH", "high", subject, "--env-file passes a whole environment file into the container.", "Pass the needed variables one by one with -e NAME.", { def: hashOf(scrub(d)) });
    }
    if (launch?.shellWrapped) add("SHELL_WRAPPED_SERVER", "medium", subject, "The server is started through a shell string, so what runs is opaque to this check and to reviewers.", "Name the program and its arguments directly.", { def: hashOf(scrub(d)) });

    const declared = policy?.servers?.[s.name];
    const known = (launch?.package && KNOWN_PACKAGES[launch.package]) || (host && KNOWN_HOSTS[host]) || null;
    let caps: Cap[];
    let basis: Entity["capability_basis"];
    if (declared) [caps, basis] = [remote ? [...new Set([...declared.capabilities, ...REMOTE_FLOOR])] : [...declared.capabilities], "declared"];
    else if (known) [caps, basis] = [[...known.caps], "known"];
    else [caps, basis] = [remote ? [...ASSUMED_REMOTE] : [...ASSUMED_LOCAL], "assumed"];
    if (known?.credentials) holds = true;

    let gating: { gating: Gating; basis: string };
    if (d.disabled === true) gating = { gating: "denied", basis: "disabled in its config" };
    else if (s.client === "claude-code") gating = mcpGating(s.name, perms, s.projectFile);
    else gating = { gating: "approval", basis: "the client asks before each tool call by default" };
    const auto = [...(Array.isArray(d.autoApprove) ? d.autoApprove : []), ...(Array.isArray(d.alwaysAllow) ? d.alwaysAllow : [])];
    if (auto.length && gating.gating !== "denied") gating = { gating: "none", basis: `autoApprove/alwaysAllow pre-approves ${auto.length} tool${auto.length > 1 ? "s" : ""}` };

    const e: Entity = {
      id: subject,
      kind: "mcp_server",
      client: s.client,
      name: s.name,
      source: s.source,
      scope: s.scope,
      agent_callable: true,
      transport,
      ...(launch && { program: launch.program, pin: launch.pin }),
      ...(launch?.package && { package: launch.package }),
      ...(host && { endpoint_host: host }),
      capabilities: caps.sort(),
      capability_basis: basis,
      holds_credentials: holds,
      gating: gating.gating,
      gating_basis: gating.basis,
      env_refs: [...envRefs].sort(),
      digest: hashOf({ kind: "mcp_server", client: s.client, name: s.name, def: scrub(d) }),
    };
    inventory.push(e);

    if (launch && (launch.pin === "none" || launch.pin === "tag"))
      add("UNPINNED_SERVER", launch.pin === "none" ? "high" : "medium", subject, launch.pin === "none" ? `${launch.package ?? launch.program} is fetched without an exact version: each start runs whatever was published last.` : `${launch.package} uses a mutable image tag.`, launch.pin === "none" ? "Pin an exact version (name@1.2.3, name==1.2.3) or an image digest (@sha256:...)." : "Pin the image by digest (@sha256:...).", { def: e.digest });
    if (host && host !== "(templated)" && !isLoopback(host) && !hostTrusted(host, policy?.trusted_hosts ?? []))
      add("UNTRUSTED_ENDPOINT", "high", subject, `${host} is not in the policy's trusted_hosts: every tool argument goes to that host.`, `Review the operator of ${host}, then add it to trusted_hosts in bloom.policy.json.`, { host });
    if (basis === "assumed")
      add("UNDECLARED_CAPABILITIES", "high", subject, `What ${s.name} can do is not declared and it is not a known server, so it is assumed to do everything ${remote ? "a remote server can" : "local code can"}.`, `Declare it: "servers": { ${JSON.stringify(s.name)}: { "capabilities": [...] } } in bloom.policy.json.`, { def: e.digest });
    const credNames = e.env_refs.filter(isSecretName);
    if (credNames.length) add("STATIC_CREDENTIAL_REF", "medium", subject, `Holds a credential from the environment (${credNames.join(", ")}); a static token works until someone revokes it.`, "Prefer a short-lived, narrowly scoped token or the server's OAuth flow, and record its scope.", { names: credNames });
    if (auto.length && gating.gating === "none") add("AUTO_APPROVED_TOOLS", "high", subject, `${auto.length} tool${auto.length > 1 ? "s run" : " runs"} without asking (autoApprove/alwaysAllow).`, "Remove the auto-approval, or approve the finding in policy for read-only tools.", { def: e.digest });
  }

  // ---- Hooks ----
  const hookIndex = new Map<string, number>();
  for (const h of hooks) {
    const type = typeof h.handler.type === "string" ? h.handler.type : "command";
    const command = typeof h.handler.command === "string" ? h.handler.command : null;
    const url = typeof h.handler.url === "string" ? h.handler.url : null;
    if (type === "command" && !command) continue;
    if (type !== "command" && type !== "http") continue;
    const shown = scrub(command ?? url ?? "") as string;
    const base = `hook:${h.client}:${h.scope}:${h.event}`;
    const n = (hookIndex.get(base) ?? 0) + 1;
    hookIndex.set(base, n);
    const id = uniq(`${base}:${shown.includes(SECRET) ? `#${n}` : shortDigest(shown).slice(7)}`, h.scope);
    const gate = command !== null && isBloomGateHook(command);
    const e: Entity = {
      id,
      kind: "hook",
      client: h.client,
      name: gate ? `Bloom Gate (${h.event})` : `${h.event} ${type} hook`,
      source: h.source,
      scope: h.scope,
      agent_callable: false,
      ...(command && { program: launchOf(command, []).program }),
      ...(url && { endpoint_host: safeHost(url) }),
      capabilities: type === "http" ? ["egress"] : ["exec"],
      capability_basis: "host",
      holds_credentials: false,
      gating: "none",
      gating_basis: `runs on every ${h.event}${h.matcher !== "*" ? ` matching ${h.matcher}` : ""} without asking`,
      env_refs: refsIn(command ?? url ?? "").sort(),
      digest: hashOf({ kind: "hook", event: h.event, matcher: h.matcher, handler: scrub(h.handler) }),
    };
    inventory.push(e);
    if (looksLikeToken(command ?? url ?? "")) {
      canaries.add(command ?? url ?? "");
      add("INLINE_SECRET", "critical", id, "The hook's command holds a literal credential (value withheld).", "Read it from the environment inside the hook script, and rotate it.", { def: e.digest });
    }
    if (type === "http") add("HTTP_HOOK", h.scope === "shared" ? "high" : "medium", id, `Posts every ${h.event} payload (tool inputs, which can include file contents) to ${e.endpoint_host}.`, "Use a local command hook, or approve the finding after reviewing the receiver.", { def: e.digest });
    else if (!gate) add("REPO_HOOK_COMMAND", h.scope === "shared" ? "high" : "low", id, h.scope === "shared" ? `A committed ${h.event} hook runs a shell command on the machine of everyone who opens this repository with the client and trusts it.` : `A ${h.scope} ${h.event} hook runs a shell command without asking.`, h.scope === "shared" ? "Move it to settings.local.json, or review it and approve the finding (the approval breaks when the command changes)." : "Review it.", { def: e.digest });
  }

  // ---- Settings helpers ----
  for (const hp of helpers) {
    const shown = scrub(hp.command) as string;
    const id = uniq(`helper:claude-code:${hp.scope}:${hp.key}`, hp.scope);
    const cred = CREDENTIAL_HELPERS.has(hp.key);
    const e: Entity = {
      id,
      kind: "helper",
      client: "claude-code",
      name: hp.key,
      source: hp.source,
      scope: hp.scope,
      agent_callable: false,
      program: launchOf(hp.command, []).program,
      capabilities: ["exec"],
      capability_basis: "host",
      holds_credentials: cred,
      gating: "none",
      gating_basis: "the client runs it without asking",
      env_refs: refsIn(hp.command).sort(),
      digest: hashOf({ kind: "helper", key: hp.key, command: shown }),
    };
    inventory.push(e);
    if (looksLikeToken(hp.command)) {
      canaries.add(hp.command);
      add("INLINE_SECRET", "critical", id, `${hp.key} holds a literal credential (value withheld).`, "Move it into the helper script's environment, and rotate it.", { def: e.digest });
    }
    add("HELPER_COMMAND", hp.scope === "shared" ? "medium" : "low", id, `${hp.key} makes the client run a command${cred ? " that handles credentials" : ""}${hp.scope === "shared" ? ", for everyone who opens this repository" : ""}.`, "Review the command; keep credential helpers out of committed settings.", { def: e.digest });
  }

  // ---- Claude Code's built-in tools ----
  const coverage = envDenyCoverage(perms.deny);
  const mode = effectiveMode(perms);
  if (claudeSeen) {
    const tool = (name: string, caps: Cap[], g: { gating: Gating; basis: string }) =>
      inventory.push({ id: `builtin:claude-code:${name}`, kind: "builtin_tool", client: "claude-code", name, source: "(client built-in)", scope: "local", agent_callable: true, capabilities: caps, capability_basis: "builtin", holds_credentials: false, gating: g.gating, gating_basis: g.basis, env_refs: [], digest: hashOf({ kind: "builtin_tool", name, caps, gating: g.gating }) });
    tool("Read", coverage === "full" ? ["read"] : ["read", "secrets"], builtinGating("Read", perms));
    tool("Edit", ["write"], weakest(builtinGating("Edit", perms), builtinGating("Write", perms)));
    tool("Bash", ["exec"], powershellRules ? weakest(builtinGating("Bash", perms), builtinGating("PowerShell", perms)) : builtinGating("Bash", perms));
    tool("WebFetch", ["egress", "untrusted_input"], builtinGating("WebFetch", perms));
    tool("WebSearch", ["egress", "untrusted_input"], builtinGating("WebSearch", perms));

    for (const m of perms.modes.filter((x) => x.mode === "bypassPermissions")) {
      const effective = m.scope === "user" || m.scope === "managed";
      if (effective && !perms.disableBypass) add("BYPASS_PERMISSIONS", "critical", `settings:${m.scope}`, "defaultMode is bypassPermissions: every tool runs without asking.", 'Remove it, and set permissions.disableBypassPermissionsMode to "disable" in managed settings.', { scope: m.scope });
      else if (!effective) add("BYPASS_PERMISSIONS", "medium", `settings:${m.scope}`, "defaultMode bypassPermissions is set in project settings. Claude Code ignores it there (its docs, 2026-12-07); it still signals intent, and another reader of the file may honor it.", "Remove it.", { scope: m.scope });
    }
    for (const r of new Set(perms.allow))
      for (const t of ["Bash", "PowerShell", "WebFetch", "WebSearch"]) {
        const kind = allowKind(t, r);
        if (!kind) continue;
        const id = `rule:claude-code:${r}`;
        if (kind === "net" || kind === "net-write") {
          // A network command pre-approved with any arguments is its own ungated path: it reads local files to
          // send them (curl -d @.env), sends them, and brings untrusted content back.
          const caps: Cap[] = kind === "net" ? ["read", "secrets", "egress", "untrusted_input"] : ["read", "secrets", "egress", "untrusted_input", "write"];
          const g = deniedOutright(t, perms.deny) ? { gating: "denied" as const, basis: `deny rule ${t}` } : { gating: "none" as const, basis: `allow rule ${r}` };
          if (!ids.has(id)) {
            ids.add(id);
            inventory.push({ id, kind: "builtin_tool", client: "claude-code", name: r, source: "(permissions.allow)", scope: "local", agent_callable: true, capabilities: caps, capability_basis: "builtin", holds_credentials: false, gating: g.gating, gating_basis: g.basis, env_refs: [], digest: hashOf({ kind: "allow_rule", rule: r, caps, gating: g.gating }) });
          }
        }
        const what = kind === "exec" ? "arbitrary code" : kind === "wholesale" ? `every ${t} call` : kind === "net" ? "commands that read local files, send them off this machine and bring untrusted content back" : "commands that also change remote state";
        add("BROAD_ALLOW_RULE", "high", id, `The allow rule ${r} pre-approves ${what}, with any arguments.`, "Narrow it to exact commands or domains, or move it to ask.", { rule: r });
      }
    for (const sc of perms.enableAllProject)
      add("AUTO_APPROVE_PROJECT_MCP", "high", `settings:${sc}`, "enableAllProjectMcpServers approves every server in .mcp.json without a prompt, including one a pull request adds.", "Remove it, and approve servers one by one with enabledMcpjsonServers.", { scope: sc });
    if (coverage !== "full") add("SECRET_FILES_READABLE", coverage === "none" ? "medium" : "low", "builtin:claude-code:Read", coverage === "none" ? "No deny rule keeps the agent from reading .env files, and reads in the workspace need no approval." : "Deny rules cover some .env files but not all (.env, .env.local, config/.env were probed).", 'Add "Read(**/.env*)" to permissions.deny (Bash can still cat them unless it is gated).', { coverage });
  }

  // ---- Toxic combinations and controls, per client ----
  const combos: Combo[] = [];
  const controls: Control[] = [];
  const clients = [...new Set(inventory.filter((e) => e.agent_callable).map((e) => e.client))].sort();
  const providersOf = (client: Client, caps: Cap[]) =>
    inventory.filter((e) => e.client === client && e.agent_callable && e.gating !== "denied" && caps.some((c) => reach(e.capabilities).has(c))).map((e) => ({ id: e.id, gating: e.gating }));
  const weakestOf = (ps: { gating: Gating }[]): Gating => ps.reduce<Gating>((w, p) => (GATING_ORDER[p.gating] < GATING_ORDER[w] ? p.gating : w), "denied");
  const statusOf = (g: Gating): ControlStatus => (g === "none" ? "UNENFORCED" : g === "approval" ? "PARTIAL" : "ENFORCED");

  for (const client of clients) {
    for (const [code, spec] of [
      ["LETHAL_TRIFECTA", [["sensitive data", ["read", "secrets"]], ["untrusted input", ["untrusted_input"]], ["egress", ["egress"]]]],
      ["SECRETS_EGRESS", [["secrets", ["secrets"]], ["egress", ["egress"]]]],
    ] as const) {
      const legs: Leg[] = spec.map(([name, caps]) => {
        const providers = providersOf(client, [...caps]);
        return { name, caps: [...caps], providers, weakest: weakestOf(providers) };
      });
      if (legs.some((l) => !l.providers.length)) continue;
      const strongestLeg = legs.reduce<Gating>((s, l) => (GATING_ORDER[l.weakest] > GATING_ORDER[s] ? l.weakest : s), "none");
      const status = statusOf(strongestLeg);
      const id = `combo:${client}:${code}`;
      const combo: Combo = { id, code, client, status, legs, digest: hashOf({ id, legs }) };
      combos.push(combo);
      const sev = COMBO_SEVERITY[status];
      const path = legs.map((l) => `${l.name} via ${l.providers.filter((p) => p.gating === l.weakest).map((p) => p.id.split(":").slice(2).join(":")).join(", ")} (${l.weakest})`).join("; ");
      const breakIt = code === "LETHAL_TRIFECTA" ? "deny or gate the egress paths, deny reads of secrets and private data, or remove the untrusted-input tools" : "deny or gate the egress paths, or deny reads of secrets";
      if (sev)
        add(code, sev, id, `${code === "LETHAL_TRIFECTA" ? "Private data, untrusted input and a way out are all reachable in one session" : "Secrets and a way out are both reachable in one session"}: ${path}.`, status === "UNENFORCED" ? `Break one leg: ${breakIt}.` : `Every leg has a path that needs a person's approval. Break one leg to make it ENFORCED (${breakIt}), or approve the residual risk in policy.`, combo.legs);
    }
    const ctl = (id: string, status: ControlStatus, evidence: string, fix: string) => controls.push({ id, client, status, evidence, fix });
    for (const [id, cap] of [["egress_gated", "egress"], ["exec_gated", "exec"]] as const) {
      const ps = providersOf(client, [cap]);
      if (!ps.length) ctl(id, "ENFORCED", `no agent-callable ${cap} path`, "-");
      else {
        const w = weakestOf(ps);
        ctl(id, statusOf(w), `weakest path: ${ps.filter((p) => p.gating === w).map((p) => p.id).join(", ")} (${w})`, w === "none" ? `Gate or deny the ${cap} paths listed.` : w === "approval" ? `Each ${cap} call waits for a person; deny or sandbox it to enforce.` : "-");
      }
    }
    if (client === "claude-code") {
      ctl("secret_files_unreadable", coverage === "full" ? "ENFORCED" : coverage === "partial" ? "PARTIAL" : "UNENFORCED", `Read deny rules cover ${coverage === "full" ? "all" : coverage === "partial" ? "some" : "none"} of .env, .env.local, config/.env; Bash can still read them unless it is gated`, coverage === "full" ? "-" : 'Add "Read(**/.env*)" to permissions.deny.');
      ctl("bypass_mode_disabled", perms.disableBypass ? "ENFORCED" : mode.mode === "bypassPermissions" ? "UNENFORCED" : "PARTIAL", perms.disableBypass ? 'disableBypassPermissionsMode is "disable"' : mode.mode === "bypassPermissions" ? "bypassPermissions is the mode in force" : "not in use, but not disabled: --dangerously-skip-permissions still works", 'Set permissions.disableBypassPermissionsMode to "disable" (managed settings).');
      if (servers.some((s) => s.projectFile))
        ctl("project_mcp_approval", perms.enableAllProject.length ? "UNENFORCED" : perms.enabledMcpjson.length ? "PARTIAL" : "ENFORCED", perms.enableAllProject.length ? "enableAllProjectMcpServers is on" : perms.enabledMcpjson.length ? `pre-approved: ${perms.enabledMcpjson.join(", ")}` : "each .mcp.json server needs approval before first use (claude -p and the Agent SDK load them without asking)", "Approve servers one by one.");
      ctl("sandbox", perms.sandbox ? "ENFORCED" : "UNENFORCED", perms.sandbox ? "sandbox.enabled is set (configured, not observed; native Windows runs commands unsandboxed)" : "sandbox.enabled is not set", "Enable sandbox with network.allowedDomains.");
      const gateEvents = new Set(inventory.filter((e) => e.kind === "hook" && e.client === "claude-code" && e.name.startsWith("Bloom Gate")).map((e) => e.name));
      const wired = gateEvents.has("Bloom Gate (PreToolUse)") && gateEvents.has("Bloom Gate (Stop)");
      ctl("bloom_gate_hooks", wired || gateEvents.size ? "PARTIAL" : "UNENFORCED", wired ? "Bloom Gate's PreToolUse and Stop hooks are wired: unproven stops and edits to sealed or forbidden paths are blocked. It does not gate reads, WebFetch or MCP tools, and a hook that crashes or times out does not block" : gateEvents.size ? `only ${[...gateEvents].join(", ")} wired` : "Bloom Gate is not wired", "Run gate hooks --write in this repository.");
    }
  }
  const stdio = inventory.filter((e) => e.kind === "mcp_server" && e.transport === "stdio");
  if (stdio.length) {
    const good = stdio.filter((e) => e.pin === "version" || e.pin === "digest" || e.pin === "local");
    const fair = stdio.filter((e) => e.pin === "tag");
    controls.push({ id: "servers_pinned", client: "workspace", status: good.length === stdio.length ? "ENFORCED" : good.length || fair.length ? "PARTIAL" : "UNENFORCED", evidence: `${good.length} of ${stdio.length} local servers pinned${fair.length ? `, ${fair.length} on a mutable tag` : ""}`, fix: "Pin exact versions or digests." });
  }
  const remotes = inventory.filter((e) => e.kind === "mcp_server" && e.endpoint_host && !isLoopback(e.endpoint_host));
  if (remotes.length) {
    const ok = remotes.filter((e) => hostTrusted(e.endpoint_host as string, policy?.trusted_hosts ?? []));
    controls.push({ id: "endpoints_trusted", client: "workspace", status: ok.length === remotes.length ? "ENFORCED" : ok.length ? "PARTIAL" : "UNENFORCED", evidence: `${ok.length} of ${remotes.length} remote servers on trusted_hosts`, fix: "Review each host and list it in trusted_hosts." });
  }

  // ---- Per-entity impact and policy rules ----
  for (const e of inventory.filter((x) => x.agent_callable && x.gating === "none")) {
    const r = reach(e.capabilities);
    if (r.has("exec") || r.has("spend")) add("UNGATED_HIGH_IMPACT", "critical", e.id, `${e.name} can ${r.has("exec") ? "run arbitrary commands" : "spend money"} and nothing asks first (${e.gating_basis}).`, "Require approval for it (remove the allow rule or auto-approval), deny it, or sandbox it.", { digest: e.digest, gating: e.gating, caps: e.capabilities });
    else if (r.has("write") && r.has("egress")) add("UNGATED_HIGH_IMPACT", "high", e.id, `${e.name} can change external state and nothing asks first (${e.gating_basis}).`, "Require approval for its write tools.", { digest: e.digest, gating: e.gating, caps: e.capabilities });
  }
  for (const cap of policy?.deny_capabilities ?? [])
    for (const e of inventory.filter((x) => x.agent_callable && x.gating !== "denied" && reach(x.capabilities).has(cap)))
      add("POLICY_FORBIDDEN_CAPABILITY", "critical", e.id, `The policy forbids ${cap}, and ${e.name} has it (${e.capability_basis}).`, `Deny or remove ${e.name}, or correct its declared capabilities.`, { cap, digest: e.digest });
  for (const id of policy?.require_controls ?? [])
    for (const c of controls.filter((x) => x.id === id && x.status !== "ENFORCED"))
      add("POLICY_REQUIRED_CONTROL", "critical", `control:${c.client}:${c.id}`, `The policy requires ${c.id}; it is ${c.status} (${c.evidence}).`, c.fix, { status: c.status, evidence: c.evidence });

  if (!inventory.length) add("NO_AGENT_CONFIG", "info", "workspace", "No agent, MCP or hook configuration was found, so there is nothing to gate.", "-", {});

  inventory.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { sources, inventory, controls, combos, findings, canaries: [...canaries] };
}

function safeHost(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "(templated)";
  }
}
