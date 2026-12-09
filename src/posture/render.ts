import { reach } from "./capabilities.ts";
import { CAPS, SEVERITY_ORDER, type Entity, type Finding, type Posture } from "./model.ts";

/** The terminal summary and the buyer's packet. Both render an already-redacted posture. */

const CAP_LABEL: Record<string, string> = { read: "read", write: "write", egress: "egress", exec: "exec", secrets: "secrets", spend: "spend", untrusted_input: "untrusted" };
const bySeverity = (a: Finding, b: Finding) => Number(b.blocking) - Number(a.blocking) || SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || (a.code < b.code ? -1 : 1);
const counts = (fs: Finding[]) =>
  (["critical", "high", "medium", "low", "info"] as const)
    .map((s) => [s, fs.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n)
    .map(([s, n]) => `${n} ${s}`)
    .join(", ") || "none";

export const approvalStanza = (f: Finding): string => JSON.stringify({ code: f.code, subject: f.subject, digest: f.digest, reason: "<why this is acceptable>" });

function capCell(e: Entity, c: string): string {
  if (e.capabilities.includes(c as Entity["capabilities"][number])) return "●";
  return reach(e.capabilities).has(c as Entity["capabilities"][number]) ? "(exec)" : "";
}

export function renderTerminal(p: Posture, command: string): string {
  const L: string[] = [];
  const read = p.scope.sources.filter((s) => s.status === "parsed").length;
  L.push(`bloom-boundary ${command} · ${p.workspace.root}${p.workspace.git ? ` @ ${p.workspace.git.commit}${p.workspace.git.dirty ? " (uncommitted changes)" : ""}` : ""} · ${read} config file${read === 1 ? "" : "s"} read · network calls ${p.network.calls}`);
  L.push(`Policy: ${p.policy.path ? `${p.policy.path} (sha256 ${(p.policy.sha256 ?? "").slice(0, 12)})` : "none"} · gate threshold ${p.policy.block_at}${p.policy.strict ? " (--strict)" : ""} · user-level configs ${p.scope.user_configs ? "included" : "not included (--include-user)"}`);
  if (p.intent) L.push(`Intent lock: ${p.intent.agent_id} · intent ${p.intent.hash.slice(0, 16)} · key ${p.intent.public_key} · ${p.intent.tools.length} tool${p.intent.tools.length === 1 ? "" : "s"} pinned (${p.intent.tools.map((t) => t.name).join(", ") || "none"})${p.epoch !== undefined ? ` · epoch ${p.epoch}` : ""}`);
  const agents = p.inventory.filter((e) => e.agent_callable);
  if (agents.length) {
    L.push("", `Agent-callable tools (${agents.length})${" ".repeat(Math.max(1, 34 - String(agents.length).length))}${CAPS.map((c) => CAP_LABEL[c].padEnd(10)).join("")}gating`);
    for (const e of agents) L.push(`  ${`${e.id} [${e.capability_basis}]`.padEnd(54)}${CAPS.map((c) => (capCell(e, c) ? (capCell(e, c) === "●" ? "●" : "·") : " ").padEnd(10)).join("")}${e.gating}`);
  }
  const auto = p.inventory.filter((e) => !e.agent_callable);
  if (auto.length) {
    L.push("", `Commands the client runs on its own (${auto.length})`);
    for (const e of auto) L.push(`  ${e.id.padEnd(54)}${e.program ?? e.endpoint_host ?? ""}  (${e.scope})`);
  }
  if (p.combos.length) {
    L.push("", "Toxic combinations");
    const short = (id: string) => id.split(":").slice(2).join(":");
    for (const c of p.combos) {
      L.push(`  ${c.code.padEnd(16)} ${c.client.padEnd(14)} ${c.status}`);
      for (const l of c.legs) L.push(`      ${l.name.padEnd(16)} ${(l.weakest === "none" ? "ungated" : l.weakest).padEnd(10)} via ${l.providers.filter((x) => x.gating === l.weakest).map((x) => short(x.id)).join(", ")}`);
    }
  }
  if (p.controls.length) {
    L.push("", "Controls (configured, not observed)");
    for (const c of p.controls) L.push(`  ${c.id.padEnd(24)} ${c.client.padEnd(14)} ${c.status.padEnd(11)} ${c.evidence}`);
  }
  if (p.drift) L.push("", `Drift since the baseline of ${p.drift.baseline_issued_at}: ${p.drift.changes.length} change${p.drift.changes.length === 1 ? "" : "s"}`);
  const fs = [...p.findings].sort(bySeverity);
  if (fs.length) {
    L.push("", `Findings (${counts(fs)})`);
    for (const f of fs) {
      const tag = f.blocking ? "BLOCK" : f.approved ? "ok   " : "     ";
      L.push(`  ${tag} ${f.severity.padEnd(8)} ${f.code.padEnd(26)} ${f.subject}${f.new ? "  (new)" : ""}`);
      if (f.blocking || SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.high) L.push(`        ${f.message}`, `        fix: ${f.fix}`);
      if (f.approved) L.push(`        approved: ${f.approved.reason}${f.approved.expires ? ` (until ${f.approved.expires})` : ""}`);
      if (f.blocking) L.push(`        to approve, add to approvals in bloom.policy.json: ${approvalStanza(f)}`);
    }
  }
  const at = `${p.gate.threshold}${p.gate.drift_threshold ? `, or drift at or above ${p.gate.drift_threshold}` : ""}`;
  L.push("", p.gate.result === "PASS" ? `Gate: PASS (no unapproved finding at or above ${at}).` : `Gate: BLOCKED by ${p.gate.blocking.length} unapproved finding${p.gate.blocking.length === 1 ? "" : "s"} at or above ${at}.`);
  return `${L.join("\n")}\n`;
}

const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function renderPacket(p: Posture, publicKey: string): string {
  const L: string[] = [];
  const agents = p.inventory.filter((e) => e.agent_callable);
  const auto = p.inventory.filter((e) => !e.agent_callable);
  const fs = [...p.findings].sort(bySeverity);
  const unenforced = p.combos.filter((c) => c.status === "UNENFORCED").length;
  const partial = p.combos.filter((c) => c.status === "PARTIAL").length;

  L.push("# Vendor security packet: agent tool boundary", "");
  L.push(`Issued ${p.issued_at} by ${p.tool.name} ${p.tool.version}. Workspace ${p.workspace.root}${p.workspace.git ? ` at commit ${p.workspace.git.commit}${p.workspace.git.dirty ? " with uncommitted changes" : ""}` : " (not a git checkout)"}. User-level configuration ${p.scope.user_configs ? "included" : "not included"}.`, "");
  L.push("This packet describes how the agent tooling in this workspace is configured. It is a static reading of configuration files, not a record of what any session did.", "");

  L.push("## 1. Executive posture and gate verdict", "");
  L.push(`- **Gate: ${p.gate.result}** at threshold \`${p.policy.block_at}\`${p.policy.strict ? " (strict)" : ""}${p.gate.drift_threshold ? `; drift blocks at \`${p.gate.drift_threshold}\`` : ""}. ${p.gate.result === "PASS" ? "No unapproved finding at or above the threshold." : `Blocking: ${p.gate.blocking.map((b) => `\`${b}\``).join(", ")}.`}`);
  L.push(`- Policy: ${p.policy.path ? `\`${p.policy.path}\`, sha256 \`${p.policy.sha256}\`` : "none; the default threshold applies"}.`);
  if (p.intent)
    L.push(`- Counterparty lock: \`${p.intent.agent_id}\`, intent \`${p.intent.hash}\`, Ed25519 key \`${p.intent.public_key}\`; ${p.intent.tools.length} MCP tool${p.intent.tools.length === 1 ? "" : "s"} pinned by digest (${p.intent.tools.map((t) => `\`${t.name}\``).join(", ") || "none"}); allowed scopes ${p.intent.constraints.allowed_scopes.map((s) => `\`${s}\``).join(", ") || "none"}.`);
  L.push(`- ${agents.length} agent-callable tool${agents.length === 1 ? "" : "s"} and ${auto.length} command${auto.length === 1 ? "" : "s"} the client runs on its own, from ${p.scope.sources.filter((s) => s.status === "parsed").length} configuration file(s).`);
  L.push(`- Toxic combinations: ${p.combos.length ? `${unenforced} unenforced, ${partial} partial, ${p.combos.length - unenforced - partial} enforced` : "none reachable"}.`);
  L.push(`- Findings: ${counts(fs)}; ${fs.filter((f) => f.approved).length} approved in policy.`);
  L.push(`- Network calls during the run: ${p.network.calls}.`, "");

  L.push("## 2. Capability and blast-radius matrix", "");
  L.push("● the tool has it; (exec) reached through a shell or code runner. Gating is what the client requires before a call: `none`, `approval` (a person approves each call), `sandboxed`, `denied`.", "");
  L.push(`| Tool | Client | Scope | ${CAPS.map((c) => CAP_LABEL[c]).join(" | ")} | Holds credential | Gating | Basis | Pin |`, `|${"---|".repeat(CAPS.length + 7)}`);
  for (const e of agents)
    L.push(`| \`${e.id}\`${e.package ? `<br>${cell(e.package)}` : e.endpoint_host ? `<br>${cell(e.endpoint_host)}` : ""} | ${e.client} | ${e.scope} | ${CAPS.map((c) => capCell(e, c)).join(" | ")} | ${e.holds_credentials ? "yes" : ""} | ${e.gating}<br>${cell(e.gating_basis)} | ${e.capability_basis} | ${e.pin ?? (e.transport && e.transport !== "stdio" ? "remote" : "-")} |`);
  if (!agents.length) L.push("| (none) |");
  if (auto.length) {
    L.push("", "Commands the client runs without asking (hooks and settings helpers). Each runs with the user's full privileges.", "");
    L.push("| Entry | Scope | Runs | Program or host | Digest |", "|---|---|---|---|---|");
    for (const e of auto) L.push(`| \`${e.id}\` | ${e.scope} | ${cell(e.gating_basis)} | ${cell(e.program ?? e.endpoint_host ?? "")} | \`${e.digest.slice(0, 16)}\` |`);
  }

  L.push("", "## 3. Toxic combinations and control gaps", "");
  L.push("A combination is UNENFORCED when every leg has a path that runs without asking, PARTIAL when breaking it relies on a person approving a call, and ENFORCED when one leg is closed by a sandbox or a deny rule.", "");
  if (p.combos.length) {
    L.push("| Combination | Client | Status | Legs (weakest path) |", "|---|---|---|---|");
    for (const c of p.combos) L.push(`| ${c.code} | ${c.client} | **${c.status}** | ${cell(c.legs.map((l) => `${l.name}: ${l.weakest === "none" ? "ungated" : l.weakest} via ${l.providers.filter((x) => x.gating === l.weakest).map((x) => `\`${x.id}\``).join(", ")}`).join("; "))} |`);
  } else L.push("No toxic combination is reachable.");
  L.push("", "| Control | Client | Status | Evidence | To enforce |", "|---|---|---|---|---|");
  for (const c of p.controls) L.push(`| ${c.id} | ${c.client} | **${c.status}** | ${cell(c.evidence)} | ${cell(c.fix)} |`);
  if (!p.controls.length) L.push("| (none applicable) | | | | |");
  L.push("", "| Severity | Code | Subject | Finding | Status |", "|---|---|---|---|---|");
  for (const f of fs) L.push(`| ${f.severity} | ${f.code} | \`${cell(f.subject)}\` | ${cell(f.message)} | ${f.blocking ? "**BLOCKING**" : f.approved ? `approved: ${cell(f.approved.reason)}${f.approved.expires ? ` (until ${f.approved.expires})` : ""}` : "reported"}${f.new ? ", new" : ""} |`);
  if (!fs.length) L.push("| - | - | - | No findings. | - |");

  L.push("", "## 4. Baseline drift summary", "");
  if (!p.drift) L.push("No baseline was given for this run.");
  else {
    L.push(`Compared with the signed baseline of ${p.drift.baseline_issued_at} (digest \`${p.drift.baseline_digest.slice(0, 16)}\`): ${p.drift.changes.length} change${p.drift.changes.length === 1 ? "" : "s"}, drift digest \`${p.drift.digest.slice(0, 16)}\`.`, "");
    if (p.drift.changes.length) {
      L.push("| Change | Subject | Before | After |", "|---|---|---|---|");
      for (const c of p.drift.changes) L.push(`| ${c.change} | \`${c.subject}\` | ${cell(c.before === undefined ? "" : JSON.stringify(c.before))} | ${cell(c.after === undefined ? "" : JSON.stringify(c.after))} |`);
    }
  }

  L.push("", "## 5. Fail-closed and redaction guarantees", "");
  L.push(
    `- **No egress.** Network traps were armed for the whole run; ${p.network.calls} attempt${p.network.calls === 1 ? " was" : "s were"} made. MCP servers were never started: capabilities come from the policy's declarations, a table of known servers, or the transport, and an undeclared server is assumed able to do everything.`,
    "- **Secret-safe reading.** `.env` files were not opened; their presence is listed by name. Values in configuration files were classified in memory; no value, and no hash of a secret value, appears in this packet or the proof.",
    "- **Redaction.** Machine paths appear as `<HOME>` and `<REPO_ROOT>`; remote servers by host only; commands by program name only; definitions by SHA-256 digest.",
    "- **Leak firewall.** This packet, the proof and the console output passed the pre-write firewall (credential shapes, the literal secrets this run saw, machine paths). One hit aborts the run with nothing written.",
    "- **Fail-closed.** A configuration file that cannot be read is a finding, not a pass. An unknown server is assumed to do everything until declared. A baseline whose digest or signature does not hold is refused. An approval binds a finding's digest, so it lapses when the definition changes.",
    "- **Limits.** Configured behavior, not observed behavior. Client semantics follow Claude Code's documentation as read on 2026-12-07. Hooks that crash or time out do not block. Settings passed on the command line, MDM or registry policy, and user-level files (unless included) are not seen.",
  );

  L.push("", "## 6. Offline verification", "");
  L.push("Verify the proof with only this folder, offline. Obtain the signer's public key from the vendor through a separate channel: a key read from this packet alone proves nothing.", "");
  L.push("```sh", `bloom-boundary verify boundary-proof.json --trust ${publicKey}`, "```", "");
  L.push(
    `Signer public key (Ed25519, base64url): \`${publicKey}\`. The proof's digest is SHA-256 of its canonical JSON (sorted keys, no whitespace) without \`digest\` and \`signature\`. The signature is Ed25519 over \`BLOOM-BOUNDARY-PROOF-v1\`, a newline and that digest.`,
    "",
    "The verifier checks that the content matches the digest, that the signature holds, that the signer is a pinned key, that this file still has the SHA-256 the proof binds, and that the recorded gate result follows from the recorded findings. It exits 0 only when every check holds.",
  );
  return `${L.join("\n")}\n`;
}
