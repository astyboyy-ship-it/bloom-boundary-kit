import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { LeakBlocked, assertClean } from "../posture/firewall.ts";
import { readIntent } from "../posture/intent.ts";
import { PROOF_SCHEMA, type Proof } from "../posture/model.ts";
import { hashOf, signerFromPem, verifySignature } from "../posture/proof.ts";
import { verifyProof } from "../posture/verify.ts";
import { UsageError, parse } from "./args.ts";
import { DECISION_DOMAIN, decide, type Decision } from "./clear.ts";
import type { Problem } from "./codes.ts";
import { LEASE_DOMAIN, LEASE_SCHEMA, RequestError, againstLock, boundsOfLease, boundsOfProof, instant, issueLease, issueProblems, leaseIntegrity, narrowing, parseLeaseRequest, windowProblem, type Bounds, type Lease } from "./lease.ts";
import { LedgerBusy, LedgerError, appendEvents, atomicWrite, readLedger, readLedgerFile } from "./ledger.ts";
import { renderMemo } from "./memo.ts";
import { ANCHORS, KINDS, MalformedError, WITNESS_DOMAIN, authentic, keyOfStatement, parseStatement, signStatement, trustProblem, type AnchorKind, type Kind, type Statement, type TrustProblem } from "./witness.ts";

/** bloom-boundary lease | witness | ledger | clear. Exit codes: 0 done, 1 refused, blocked or not verified, 2 usage or input, 4 leak firewall. */
export const AUTHORITY_COMMANDS = ["lease", "witness", "ledger", "clear"] as const;
type Io = { stdout: (s: string) => void; stderr: (s: string) => void; env: Record<string, string | undefined>; cwd: string };

export const AUTHORITY_USAGE = `bloom-boundary: authority handed down (leases), what the outside world saw (witnesses), and whether to pay (clear).

  bloom-boundary lease issue --parent <proof|lease> --trust <key> --request <request.json> --key <pem> --ledger <file> --out <lease.json>
  bloom-boundary lease verify <lease.json> --trust <key> [--parent <proof|lease>]
  bloom-boundary witness sign --kind <settlement|tool-receipt|check> --ref <id> --anchor <intent|lock|lease|attestation>:<hash>
                              --facts <facts.json> --observed-at <ISO time> --key <pem> --out <statement.json>
  bloom-boundary witness add <statement.json>... --ledger <file> [--witness-trust <key>]... [--intent <intent.json>]
  bloom-boundary ledger verify <file>
  bloom-boundary clear --intent <intent.json> --boundary <proof> --trust <key> --attestation <gate-attestation.json>
                       --gate-trust <key> [--lease <lease.json>] [--ledger <file>] [--witness-trust <key>]...
                       [--require <settlement|tool-receipt|check>]... [--key <pem>] [--out <folder>] [--json]

Every command also takes --now <ISO time>, the only clock it reads (default: now, and the output records it).
Exit codes: 0 done (clear: CLEARED), 1 refused, blocked, UNPROVEN or INVALID, 2 usage or input error, 4 leak firewall.
`;


export async function authorityMain(argv: string[], io: Io): Promise<number> {
  const [cmd, sub, ...rest] = argv;
  const say = (s: string) => io.stdout(`${s}\n`);
  try {
    if (sub === "--help" || sub === "-h") return say(AUTHORITY_USAGE.trimEnd()), 0;
    const at = (p: string) => resolve(io.cwd, p);
    const readJson = (p: string, what: string): unknown => {
      try {
        return JSON.parse(readFileSync(at(p), "utf8").replace(/^\uFEFF/, ""));
      } catch {
        throw new UsageError(`${what} is not a readable JSON file: ${p}`);
      }
    };
    const beside = (p: string) => (name: string) => {
      try {
        return readFileSync(join(dirname(at(p)), name));
      } catch {
        return null;
      }
    };
    const shown = (p: string) => relative(io.cwd, at(p)).split("\\").join("/") || ".";
    /** A parent of a lease: a locked, passing boundary proof or a lease, with its integrity checked. */
    const parentOf = (p: string, trust: string[]): { schema: string; digest: string; bounds: Bounds; isLease: boolean; problems: Problem[] } => {
      const doc = readJson(p, "--parent") as Record<string, unknown>;
      if (doc?.schema === LEASE_SCHEMA) {
        const problems = leaseIntegrity(doc, trust).map((x) => ({ ...x, subject: "parent" }));
        return problems.length ? { schema: LEASE_SCHEMA, digest: "", bounds: null as unknown as Bounds, isLease: true, problems } : { schema: LEASE_SCHEMA, digest: String(doc.digest), bounds: boundsOfLease(doc as unknown as Lease), isLease: true, problems };
      }
      if (doc?.schema !== PROOF_SCHEMA) throw new UsageError("--parent must be a bloom-boundary proof (packet --intent) or a lease");
      const v = verifyProof(doc, trust, beside(p));
      const proof = doc as unknown as Proof;
      const problems: Problem[] = v.ok ? [] : [{ code: "CHAIN_BROKEN", subject: "parent", detail: v.problems.join("; ") }];
      if (v.ok && !proof.intent) problems.push({ code: "CHAIN_BROKEN", subject: "parent", detail: "the proof is not locked to an intent (bloom-boundary packet --intent)" });
      if (v.ok && proof.gate.result !== "PASS") problems.push({ code: "BOUNDARY_BLOCKED", subject: "parent", detail: `a BLOCKED boundary delegates nothing: ${proof.gate.blocking.join(", ")}` });
      return { schema: PROOF_SCHEMA, digest: proof.digest, bounds: problems.length ? (null as unknown as Bounds) : boundsOfProof(proof), isLease: false, problems };
    };
    const refuse = (verb: string, problems: Problem[], wrote = "; nothing was written") => {
      say(`${verb}: ${problems.map((p) => p.code).filter((c, i, xs) => xs.indexOf(c) === i).join(", ")}${wrote}`);
      for (const p of problems) say(`  - ${p.code} ${p.subject}: ${p.detail}`);
      return 1;
    };
    /** Writes a file this command owns; one that holds other content is never overwritten. */
    const writeOwn = (p: string, text: string) => {
      if (existsSync(at(p)) && readFileSync(at(p), "utf8") !== text) throw new UsageError(`${p} already holds another file: choose a new path`);
      if (!existsSync(at(p))) atomicWrite(at(p), text);
    };

    if (cmd === "lease" && sub === "issue") {
      const f = parse(rest);
      const trust = f.keys("trust");
      if (!trust.length) throw new UsageError("--trust <key> is required: the parent's signer must be pinned");
      const parent = parentOf(f.need("parent"), trust);
      const req = parseLeaseRequest(readJson(f.need("request"), "--request"));
      const ledger = at(f.need("ledger"));
      const out = f.need("out");
      if (parent.problems.length) return refuse("LEASE REFUSED", parent.problems);
      const problems = issueProblems(parent.bounds, parent.isLease, req, instant(f.now));
      if (problems.length) return refuse("LEASE REFUSED", problems);
      const lease = issueLease(parent, req, signerFromPem(readFileSync(at(f.need("key")), "utf8"), LEASE_DOMAIN));
      const text = `${JSON.stringify(lease, null, 2)}\n`;
      if (existsSync(at(out)) && readFileSync(at(out), "utf8") !== text) throw new UsageError(`${out} already holds another file: choose a new path`);
      const [r] = appendEvents(ledger, [{ kind: "lease", payload: lease, onConflict: "refuse" }], f.now);
      if (r?.outcome === "IDEMPOTENCY_CONFLICT") return refuse("LEASE REFUSED", [{ code: "IDEMPOTENCY_CONFLICT", subject: `lease:${req.lease_id}`, detail: `${req.lease_id} was already issued under this parent with other terms (ledger seq ${r.first?.seq})` }]);
      writeOwn(out, text);
      say(`LEASE ${r?.outcome === "RECORDED" ? "ISSUED" : "ALREADY ISSUED (DUPLICATE_IGNORED)"} ${lease.lease_id}: tools ${lease.tools.map((t) => t.name).join(", ") || "none"} · scopes ${lease.allowed_scopes.join(", ") || "none"} · cap $${lease.max_spend_usd} · ${lease.not_before} → ${lease.not_after} · epoch ${lease.epoch}`);
      say(`  lease ${lease.digest.slice(0, 16)} under ${parent.isLease ? "lease" : "lock"} ${parent.digest.slice(0, 16)}; written to ${shown(out)}; ledger ${r?.outcome}`);
      return 0;
    }

    if (cmd === "lease" && sub === "verify") {
      const f = parse(rest);
      const file = f.pos[0] ?? (() => { throw new UsageError("lease verify needs the lease file"); })();
      const doc = readJson(file, "the lease");
      const trust = f.keys("trust");
      const problems = leaseIntegrity(doc, trust);
      const lease = doc as Lease;
      if (!problems.length && f.one("parent")) {
        const parent = parentOf(f.need("parent"), trust);
        problems.push(...parent.problems);
        if (!parent.problems.length) {
          // A lock: the lease must be under it (or it is STALE_EPOCH, or CHAIN_BROKEN) and inside its bounds. A lease: the very parent.
          if (!parent.isLease) problems.push(...againstLock(lease, parent.bounds));
          else if (parent.digest !== lease.parent.digest) problems.push({ code: "CHAIN_BROKEN", subject: "parent", detail: `the lease names parent ${lease.parent.digest.slice(0, 12)}, not ${parent.digest.slice(0, 12)}` });
          else problems.push(...narrowing(parent.bounds, lease));
        }
      }
      if (!problems.length && f.one("now")) {
        const w = windowProblem(`lease:${lease.lease_id}`, lease, instant(f.now));
        if (w) problems.push(w);
      }
      if (problems.length) return refuse(`INVALID ${shown(file)}`, problems, "");
      say(`VALID ${lease.lease_id}: signed by ${lease.signer.public_key}, lease ${lease.digest.slice(0, 16)}, epoch ${lease.epoch}, ${lease.not_before} → ${lease.not_after}${f.one("now") ? `, in force at ${f.now}` : ""}`);
      return 0;
    }

    if (cmd === "witness" && sub === "sign") {
      const f = parse(rest);
      const kind = f.need("kind") as Kind;
      if (!KINDS.includes(kind)) throw new UsageError(`--kind takes ${KINDS.join(", ")}`);
      const [ak, hash] = f.need("anchor").split(":");
      if (!ANCHORS.includes(ak as AnchorKind)) throw new UsageError(`--anchor takes <${ANCHORS.join("|")}>:<64-hex hash>`);
      let st: Statement;
      try {
        st = signStatement({ kind, ref: f.need("ref"), anchor: { kind: ak as AnchorKind, hash: String(hash) }, observed_at: f.need("observed-at"), facts: readJson(f.need("facts"), "--facts") as Statement["facts"] }, signerFromPem(readFileSync(at(f.need("key")), "utf8"), WITNESS_DOMAIN));
      } catch (e) {
        if (e instanceof MalformedError) throw new UsageError(`the statement would be malformed: ${e.message}`);
        throw e;
      }
      writeOwn(f.need("out"), `${JSON.stringify(st, null, 2)}\n`);
      say(`SIGNED ${st.kind} ${st.ref} → ${shown(f.need("out"))} (issuer ${st.issuer.public_key}, idempotency key ${keyOfStatement(st).slice(0, 16)})`);
      return 0;
    }

    if (cmd === "witness" && sub === "add") {
      const f = parse(rest);
      if (!f.pos.length) throw new UsageError("witness add needs one or more statement files");
      const trust = f.keys("witness-trust");
      let counterparty: string | null = null;
      if (f.one("intent")) {
        try {
          counterparty = readIntent(readFileSync(at(f.need("intent")), "utf8")).public_key;
        } catch (e) {
          throw new UsageError(`--intent: ${e instanceof Error ? e.message : String(e)}`);
        }
      }
      // The trust rule `clear` applies, so ingestion never records what clearing would call WITNESS_UNTRUSTED.
      const why: Record<TrustProblem, (st: Statement) => string> = {
        unpinned: (st) => `issuer ${st.issuer.public_key.slice(0, 12)}… is not pinned (--witness-trust, or --intent for the counterparty)`,
        "self-witness": (st) => `the counterparty signed this ${st.kind} itself: a ${st.kind} must come from an independent issuer`,
        "not-counterparty": () => "a tool receipt must be signed by the counterparty's own key (the one --intent names)",
        "needs-intent": () => "a tool receipt is trusted only from the counterparty's own key: pass --intent <intent.json>",
      };
      const ledger = at(f.need("ledger"));
      const rows: { file: string; outcome: string; detail: string }[] = [];
      const events: { st: Statement; row: number }[] = [];
      for (const file of f.pos) {
        let st: Statement;
        try {
          st = parseStatement(readJson(file, "a statement"));
        } catch (e) {
          rows.push({ file, outcome: "MALFORMED", detail: e instanceof Error ? e.message : String(e) });
          continue;
        }
        const label = `${st.kind} ${st.ref}`;
        const t = trustProblem(st, trust, counterparty);
        if (!authentic(st)) rows.push({ file, outcome: "WITNESS_UNTRUSTED", detail: `${label}: the signature does not verify under its issuer key` });
        else if (t) rows.push({ file, outcome: "WITNESS_UNTRUSTED", detail: `${label}: ${why[t](st)}` });
        else events.push({ st, row: rows.push({ file, outcome: "", detail: label }) - 1 });
      }
      const results = appendEvents(ledger, events.map((e) => ({ kind: "witness" as const, payload: e.st as unknown as Statement & { digest: string }, onConflict: "record" as const })), f.now);
      results.forEach((r, i) => {
        const row = rows[(events[i] as { row: number }).row] as { outcome: string; detail: string };
        row.outcome = r.outcome;
        if (r.outcome === "IDEMPOTENCY_CONFLICT") row.detail += `: key ${r.key.slice(0, 12)} was first recorded at seq ${r.first?.seq} with another payload; flagged, not replaced`;
      });
      const { records, head } = readLedgerFile(ledger);
      for (const r of rows) say(`  ${r.outcome.padEnd(20)} ${r.detail}`);
      const n = (o: string) => rows.filter((r) => r.outcome === o).length;
      say(`Ledger ${shown(ledger)}: ${n("RECORDED")} recorded, ${n("DUPLICATE_IGNORED")} duplicate(s) ignored, ${n("IDEMPOTENCY_CONFLICT")} conflict(s) flagged, ${n("WITNESS_UNTRUSTED") + n("MALFORMED")} refused; ${records.length} records, head ${head ? head.slice(0, 16) : "-"}`);
      return rows.every((r) => r.outcome === "RECORDED" || r.outcome === "DUPLICATE_IGNORED") ? 0 : 1;
    }

    if (cmd === "ledger" && sub === "verify") {
      const file = rest[0] ?? (() => { throw new UsageError("ledger verify needs the ledger file"); })();
      if (!existsSync(at(file))) throw new UsageError(`${file} does not exist`);
      const { records, head } = readLedger(readFileSync(at(file), "utf8"));
      const n = (p: (r: (typeof records)[number]) => boolean) => records.filter(p).length;
      say(`VALID ${shown(file)}: ${records.length} records (${n((r) => r.kind === "lease")} lease, ${n((r) => r.kind === "witness")} witness, ${n((r) => r.outcome === "IDEMPOTENCY_CONFLICT")} conflict flagged); head ${head ?? "-"}`);
      return 0;
    }

    if (cmd === "clear") {
      const f = parse([sub ?? "", ...rest].filter(Boolean));
      const require = f.all("require") as Kind[];
      for (const k of require) if (!KINDS.includes(k)) throw new UsageError(`--require takes ${KINDS.join(", ")}`);
      const ledgerPath = f.one("ledger");
      if (ledgerPath && !existsSync(at(ledgerPath))) throw new UsageError(`--ledger ${ledgerPath} does not exist (witness add creates it)`);
      const boundaryPath = f.need("boundary");
      const body = decide({ intentText: readFileSync(at(f.need("intent")), "utf8"), boundary: readJson(boundaryPath, "--boundary"), readBoundaryArtifact: beside(boundaryPath), attestation: readJson(f.need("attestation"), "--attestation"), lease: f.one("lease") ? readJson(f.need("lease"), "--lease") : null, ledgerText: ledgerPath ? readFileSync(at(ledgerPath), "utf8") : null, trust: f.keys("trust"), gateTrust: f.keys("gate-trust"), witnessTrust: f.keys("witness-trust"), require, now: f.now });
      let decision: Decision = body;
      if (f.one("key")) {
        const signer = signerFromPem(readFileSync(at(f.need("key")), "utf8"), DECISION_DOMAIN);
        const signed = { ...body, signer: { kind: "key-file" as const, label: "Ed25519 key file (--key)", public_key: signer.publicKey } };
        const digest = hashOf(signed);
        decision = { ...signed, digest, signature: signer.sign(digest) };
        if (!verifySignature(signer.publicKey, digest, decision.signature, DECISION_DOMAIN)) throw new Error("the decision's signature does not verify; nothing was written");
      }
      const out = at(f.one("out") ?? "bloom-clearing-decision");
      if (existsSync(out) && (!statSync(out).isDirectory() || (readdirSync(out).length && !readdirSync(out).includes(".bloom-clearing-decision")))) throw new UsageError(`--out ${shown(out)} already holds other files: choose a new or empty folder`);
      const json = `${JSON.stringify(decision, null, 2)}\n`;
      const md = renderMemo(decision);
      const summary = [`CLEARING ${decision.status}${decision.blockers.length ? `: ${[...new Set(decision.blockers.map((b) => b.code))].join(", ")}` : ""} · settlement ${decision.settlement} $${decision.authority.settled_usd} of ${decision.authority.max_spend_usd === null ? "no cap" : `$${decision.authority.max_spend_usd}`} · decision ${decision.decision_key.slice(0, 16)}`, ...decision.blockers.map((b) => `  - ${b.code} ${b.subject}: ${b.detail}`), `Wrote ${shown(out)}/: clearing-decision.json, CLEARING_DECISION.md`].join("\n");
      const real = (p: string) => (existsSync(p) ? realpathSync.native(p) : p);
      assertClean([{ path: "clearing-decision.json", content: json }, { path: "CLEARING_DECISION.md", content: md }, { path: "(console output)", content: summary }], { canaries: [], paths: [...new Set([real(homedir()), real(io.cwd), ...(io.env.BLOOM_BOUNDARY_HOME ? [real(io.env.BLOOM_BOUNDARY_HOME)] : [])])] });
      atomicWrite(join(out, ".bloom-clearing-decision"), "Written by bloom-boundary clear; replaced on every run.\n");
      atomicWrite(join(out, "clearing-decision.json"), json);
      atomicWrite(join(out, "CLEARING_DECISION.md"), md);
      io.stdout(f.json ? json : `${summary}\n`);
      return decision.status === "CLEARED" ? 0 : 1;
    }
    throw new UsageError(`unknown command "${[cmd, sub].filter(Boolean).join(" ")}"`);
  } catch (e) {
    if (e instanceof UsageError) return io.stderr(`bloom-boundary: ${e.message}\n\n${AUTHORITY_USAGE}`), 2;
    if (e instanceof RequestError) return io.stderr(`bloom-boundary: ${e.message}:\n${e.problems.map((p) => `  - ${p}`).join("\n")}\n`), 2;
    if (e instanceof LedgerBusy) return say(`LEDGER_BUSY: ${e.message}; nothing was written (try again)`), 1;
    if (e instanceof LedgerError) return say(`CHAIN_BROKEN: the ledger was refused: ${e.message}; nothing was written`), 1;
    if (e instanceof LeakBlocked) return io.stderr(`bloom-boundary: ${e.message}; nothing was written.\n${e.leaks.map((l) => `  - ${l.artifact} line ${l.line}: ${l.kind}`).join("\n")}\n`), 4;
    io.stderr(`bloom-boundary: ${cmd} failed and gives no verdict: ${e instanceof Error ? e.message : String(e)}\n`);
    return 1;
  }
}
