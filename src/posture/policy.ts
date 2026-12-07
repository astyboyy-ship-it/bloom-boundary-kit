import { CAPS, SEVERITIES, SEVERITY_ORDER, blocks, type Cap, type Finding, type Severity } from "./model.ts";
import { HEX64 } from "./proof.ts";

/**
 * `bloom.policy.json`, schema `bloom-boundary-policy/1`. Data, not code: what the gate blocks at, which servers
 * are declared to do what, which hosts are trusted, which capabilities and missing controls are never allowed, and
 * which findings a person approved.
 *
 * An approval names the finding's code, its subject and the digest of the evidence it was raised on. Change the
 * server's command, endpoint, arguments or gating and the digest changes, so the old approval no longer applies and
 * the drift has to be approved again. An approval may also expire.
 */
export const POLICY_SCHEMA = "bloom-boundary-policy/1";

export type Approval = { code: string; subject: string; digest: string; reason: string; expires?: string };
export type Policy = {
  schema: typeof POLICY_SCHEMA;
  block_at?: Severity;
  trusted_hosts?: string[];
  servers?: Record<string, { capabilities: Cap[]; reason?: string }>;
  deny_capabilities?: Cap[];
  require_controls?: string[];
  approvals?: Approval[];
};

export const CONTROL_IDS = ["egress_gated", "exec_gated", "secret_files_unreadable", "bypass_mode_disabled", "project_mcp_approval", "sandbox", "bloom_gate_hooks", "servers_pinned", "endpoints_trusted"] as const;

export class PolicyError extends Error {
  readonly problems: string[];
  constructor(problems: string[]) {
    super(`the policy file has ${problems.length} problem${problems.length > 1 ? "s" : ""}`);
    this.problems = problems;
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const DATE = /^\d{4}-\d{2}-\d{2}$/;

/** Every problem, each with its JSON path. Unknown fields are errors: a typo must not silently loosen the gate. */
export function parsePolicy(value: unknown): Policy {
  const p: string[] = [];
  if (!isObj(value)) throw new PolicyError(["$: expected a JSON object"]);
  const known = new Set(["schema", "block_at", "trusted_hosts", "servers", "deny_capabilities", "require_controls", "approvals"]);
  for (const k of Object.keys(value)) if (!known.has(k)) p.push(`$.${k}: unknown field`);
  if (value.schema !== POLICY_SCHEMA) p.push(`$.schema: expected "${POLICY_SCHEMA}"`);
  if (value.block_at !== undefined && !SEVERITIES.includes(value.block_at as Severity)) p.push(`$.block_at: one of ${SEVERITIES.join(", ")}`);
  const strings = (v: unknown, path: string) => {
    if (v !== undefined && (!Array.isArray(v) || v.some((x) => typeof x !== "string" || !x))) p.push(`${path}: expected a list of non-empty strings`);
  };
  const caps = (v: unknown, path: string) => {
    if (v === undefined) return;
    if (!Array.isArray(v)) return p.push(`${path}: expected a list of capabilities`);
    v.forEach((c, i) => {
      if (!CAPS.includes(c as Cap)) p.push(`${path}[${i}]: "${String(c)}" is not one of ${CAPS.join(", ")}`);
    });
  };
  strings(value.trusted_hosts, "$.trusted_hosts");
  caps(value.deny_capabilities, "$.deny_capabilities");
  strings(value.require_controls, "$.require_controls");
  if (Array.isArray(value.require_controls))
    value.require_controls.forEach((c, i) => {
      if (typeof c === "string" && !(CONTROL_IDS as readonly string[]).includes(c)) p.push(`$.require_controls[${i}]: "${c}" is not a control (${CONTROL_IDS.join(", ")})`);
    });
  if (value.servers !== undefined) {
    if (!isObj(value.servers)) p.push("$.servers: expected an object keyed by server name");
    else
      for (const [name, s] of Object.entries(value.servers)) {
        const path = `$.servers[${JSON.stringify(name)}]`;
        if (!isObj(s)) {
          p.push(`${path}: expected an object`);
          continue;
        }
        for (const k of Object.keys(s)) if (k !== "capabilities" && k !== "reason") p.push(`${path}.${k}: unknown field`);
        if (s.capabilities === undefined) p.push(`${path}.capabilities: required (an empty list declares a server that can do nothing)`);
        caps(s.capabilities, `${path}.capabilities`);
      }
  }
  if (value.approvals !== undefined) {
    if (!Array.isArray(value.approvals)) p.push("$.approvals: expected a list");
    else
      value.approvals.forEach((a, i) => {
        const path = `$.approvals[${i}]`;
        if (!isObj(a)) return p.push(`${path}: expected an object`);
        for (const k of Object.keys(a)) if (!["code", "subject", "digest", "reason", "expires"].includes(k)) p.push(`${path}.${k}: unknown field`);
        for (const k of ["code", "subject", "reason"]) if (typeof a[k] !== "string" || !(a[k] as string).trim()) p.push(`${path}.${k}: required`);
        if (typeof a.digest !== "string" || !HEX64.test(a.digest)) p.push(`${path}.digest: required, the 64-character digest the finding prints (an approval without one would survive any change)`);
        if (a.expires !== undefined && (typeof a.expires !== "string" || !DATE.test(a.expires))) p.push(`${path}.expires: a date such as 2027-01-31`);
      });
  }
  if (p.length) throw new PolicyError(p);
  return value as Policy;
}

/** The gate's threshold: the policy's, or critical; --strict lowers it to high at most. */
export function thresholdOf(policy: Policy | null, strict: boolean): Severity {
  const base: Severity = policy?.block_at ?? "critical";
  return strict && SEVERITY_ORDER[base] > SEVERITY_ORDER.high ? "high" : base;
}

/** Marks each finding approved (when an unexpired approval names its code, subject and digest) and blocking. */
export function applyApprovals(findings: Finding[], policy: Policy | null, threshold: Severity, driftThreshold: Severity | null, today: string): Finding[] {
  const approvals = policy?.approvals ?? [];
  return findings.map((f) => {
    const same = approvals.filter((a) => a.code === f.code && a.subject === f.subject);
    const match = same.find((a) => a.digest === f.digest && (!a.expires || a.expires >= today));
    let message = f.message;
    if (!match && same.length) {
      const expired = same.find((a) => a.digest === f.digest);
      message += expired ? ` An approval for it expired on ${expired.expires}.` : " An approval exists for an earlier definition (its digest no longer matches), so it does not apply.";
    }
    const approved = match ? { reason: match.reason, ...(match.expires && { expires: match.expires }) } : undefined;
    return { ...f, message, approved, blocking: blocks({ ...f, approved }, threshold, driftThreshold) };
  });
}
