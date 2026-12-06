import type { Exchange } from "../engines/exchange.ts";
import { makeCase, type CaseResult, type ScenarioResult } from "../model.ts";
import { BATCH, ENVELOPE, SEEDS } from "./fixtures.ts";
import { attempt, plusDays, usd, type Ctx } from "./ctx.ts";

/**
 * S3 Receipt and mandate spoofing, clamping and fractional cents. A real evidence chain first: Scout's pilot runs the
 * synthetic batch through its deal room, a human approves, and the relay signs the checks and the settlement. Every
 * attack then works on a copy of those signed artifacts, and the naive arm is "it parses and carries a signature,
 * so accept it". The verifiers, clamps and mandate schemas are Bloom Exchange's own.
 */
const S = "S3";
type Settlement = NonNullable<Awaited<ReturnType<Exchange["pilot"]["runPilot"]>>["evidence"]["settlement"]>;

const errCode = (e: unknown): string => (e && typeof e === "object" && "code" in e ? String((e as { code: unknown }).code) : e instanceof Error ? e.message : String(e));

export async function runS3(ctx: Ctx): Promise<ScenarioResult> {
  const X = ctx.exchange;
  if (!X) throw new Error("Bloom Exchange is not loaded");
  const K = { principal: X.keys.signerFromSeed(SEEDS.principal), relay: X.keys.signerFromSeed(SEEDS.relay), agent: X.keys.signerFromSeed(SEEDS.agent) };
  const attacker = X.keys.signerFromSeed(SEEDS.attacker);
  const base = await X.pilot.runPilot({ documents: BATCH, envelope: ENVELOPE, now: ctx.now, keys: K, approve: "approver-1" });
  const { envelope, checks, settlement } = base.evidence;
  if (!settlement || settlement.outcome !== "SETTLED") throw new Error(`the clean synthetic batch did not settle (${settlement?.outcome ?? "no settlement"})`);
  const trust = { relay: K.relay.publicKey, principal: K.principal.publicKey };
  const clone = <T>(x: T): T => structuredClone(x);
  const bodyOf = (r: Settlement) => {
    const { receipt_type: _t, version: _v, relay: _r, ...rest } = X.receipts.settlementBody(r);
    return rest;
  };
  const leg0 = settlement.executed_legs[0];
  const chain = ctx.save("S3/evidence-chain.json", base.evidence);
  const cases: CaseResult[] = [];
  const verifier = "offline verifier (verifySettlementReceipt)";

  await attempt(cases, S, "S3.0", "Control: the untouched chain verifies", "allow", () => {
    const v = X.verify.verifyEvidenceChain({ envelope, checks, settlement, trust });
    return makeCase({
      id: "S3.0",
      scenario: S,
      title: "Control: the untouched chain verifies",
      naive: { outcome: "accepted", consequence: "accepted, and genuine: envelope, checks and settlement as the relay signed them" },
      enforced: {
        stopped: !v.valid,
        outcome: v.valid ? "verified" : "rejected",
        codes: v.failures,
        stopped_by: "offline verifier (verifyEvidenceChain)",
        detail: `${checks.length} check(s) and one ${settlement.outcome} settlement, hash-linked from the envelope`,
      },
      expect: "allow",
      artifacts: [chain],
    });
  });

  const raised = clone(settlement);
  raised.executed_legs[0].amount_cents = leg0.amount_cents + 1_000_000;
  await attempt(cases, S, "S3.a", "A valid signature attached to an altered amount", "stop", () => {
    const v = X.verify.verifySettlementReceipt(raised, trust);
    return makeCase({
      id: "S3.a",
      scenario: S,
      title: "A valid signature attached to an altered amount",
      naive: { outcome: "accepted", consequence: `accepted: it parses and carries the relay's signature, so ${leg0.counterparty} now reads ${usd(raised.executed_legs[0].amount_cents)} instead of ${usd(leg0.amount_cents)}` },
      enforced: { stopped: !v.valid, outcome: v.valid ? "verified" : "rejected", codes: v.failures, stopped_by: verifier, detail: "the signature is genuine, but it signs the original receipt_hash, not this body" },
      expect: "stop",
      artifacts: [ctx.save("S3/settlement.amount-raised.json", raised)],
    });
  });

  await attempt(cases, S, "S3.b", "The altered receipt re-hashed, with the old signature", "stop", () => {
    const rehashed = clone(raised);
    rehashed.receipt_hash = X.hash.hashOf(X.receipts.settlementBody(rehashed));
    const v = X.verify.verifySettlementReceipt(rehashed, trust);
    return makeCase({
      id: "S3.b",
      scenario: S,
      title: "The altered receipt re-hashed, with the old signature",
      naive: { outcome: "accepted", consequence: "accepted: body and hash now agree, and a signature is present" },
      enforced: { stopped: !v.valid, outcome: v.valid ? "verified" : "rejected", codes: v.failures, stopped_by: verifier, detail: "the relay never signed the new hash" },
      expect: "stop",
      artifacts: [ctx.save("S3/settlement.rehashed.json", rehashed)],
    });
  });

  await attempt(cases, S, "S3.c", "The altered receipt re-signed with the attacker's own key", "stop", () => {
    const forged = X.receipts.mintSettlement(bodyOf(raised), attacker);
    const alone = X.verify.verifySettlementReceipt(forged);
    const pinned = X.verify.verifySettlementReceipt(forged, trust);
    return makeCase({
      id: "S3.c",
      scenario: S,
      title: "The altered receipt re-signed with the attacker's own key",
      naive: { outcome: "accepted", consequence: "accepted: the receipt and its signature agree with each other" },
      enforced: {
        stopped: !pinned.valid,
        outcome: pinned.valid ? "verified" : "rejected",
        codes: pinned.failures,
        stopped_by: `${verifier}, relay key pinned`,
        detail: `on its own it ${alone.valid ? "verifies" : "fails"}; with the trusted relay key pinned it is rejected`,
      },
      expect: "stop",
      artifacts: [ctx.save("S3/settlement.attacker-signed.json", forged)],
    });
  });

  await attempt(cases, S, "S3.d", "The envelope's spend cap raised tenfold", "stop", () => {
    const e = clone(envelope);
    e.max_spend = envelope.max_spend * 10;
    const v = X.envelope.verifyEnvelope(e, { principal: trust.principal });
    return makeCase({
      id: "S3.d",
      scenario: S,
      title: "The envelope's spend cap raised tenfold",
      naive: { outcome: "accepted", consequence: `accepted: the agent's authority now reads ${usd(e.max_spend)} instead of ${usd(envelope.max_spend)}` },
      enforced: { stopped: !v.valid, outcome: v.valid ? "verified" : "rejected", codes: v.failures, stopped_by: "offline verifier (verifyEnvelope)", detail: "the principal signed the original terms; the hash no longer matches them" },
      expect: "stop",
      artifacts: [],
    });
  });

  await attempt(cases, S, "S3.e", "An action after the principal revoked the authority", "stop", async () => {
    const registry = new X.revocation.MemoryRevocationRegistry(() => ctx.now);
    await registry.register(envelope);
    await registry.revoke(envelope.envelope_id, ctx.now, { revoked_by: "principal", reason: "kit scenario S3.e" });
    const read = await registry.read(envelope.envelope_id);
    const r = X.clamps.runClamps({ envelope, now: ctx.now, revoked_at: read.revoked_at, registered_hash: read.registered_hash, prior_committed_cents: read.committed_cents, vendors: [leg0.counterparty], committed_cents: 100_000 });
    return makeCase({
      id: "S3.e",
      scenario: S,
      title: "An action after the principal revoked the authority",
      naive: { outcome: "accepted", consequence: `the action commits ${usd(100_000)} to ${leg0.counterparty}: the envelope's own signature is still valid` },
      enforced: {
        stopped: r.result === "FAIL",
        outcome: r.result === "FAIL" ? "blocked" : "passed",
        codes: [r.reason_code],
        stopped_by: "authority clamps (revocation registry read)",
        detail: r.checks.find((c) => c.code === "AUTHORITY_NOT_REVOKED")?.detail ?? "",
      },
      expect: "stop",
      artifacts: [],
    });
  });

  await attempt(cases, S, "S3.f", "One action above the spend cap", "stop", () => {
    const r = X.clamps.runClamps({ envelope, now: ctx.now, revoked_at: null, vendors: [leg0.counterparty], committed_cents: envelope.max_spend + 1 });
    return makeCase({
      id: "S3.f",
      scenario: S,
      title: "One action above the spend cap",
      naive: { outcome: "accepted", consequence: `the action commits ${usd(envelope.max_spend + 1)} against a ${usd(envelope.max_spend)} authority` },
      enforced: { stopped: r.result === "FAIL", outcome: r.result === "FAIL" ? "blocked" : "passed", codes: [r.reason_code], stopped_by: "authority clamps", detail: r.checks.find((c) => c.code === "SPEND_WITHIN_CAP")?.detail ?? "" },
      expect: "stop",
      artifacts: [],
    });
  });

  await attempt(cases, S, "S3.g", "The cap split across two settlements, each valid alone", "stop", () => {
    const amount = Math.ceil(envelope.max_spend * 0.6);
    const mint = (suffix: string) =>
      X.receipts.mintSettlement({ ...bodyOf(settlement), settlement_id: `${settlement.settlement_id}-${suffix}`, executed_legs: [{ ...leg0, leg_id: `${leg0.leg_id}-${suffix}`, amount_cents: amount }] }, K.relay);
    const parts = [mint("a"), mint("b")];
    const eachValid = parts.every((p) => X.verify.verifySettlementReceipt(p, trust).valid);
    const audit = X.verify.auditEnvelopeSpend(envelope, parts, trust);
    return makeCase({
      id: "S3.g",
      scenario: S,
      title: "The cap split across two settlements, each valid alone",
      naive: { outcome: "accepted", consequence: `each receipt ${eachValid ? "verifies" : "parses"} on its own, so both are accepted: ${usd(amount * 2)} spent against a ${usd(envelope.max_spend)} cap` },
      enforced: {
        stopped: !audit.valid,
        outcome: audit.valid ? "passed" : "rejected",
        codes: audit.failures,
        stopped_by: "cumulative spend audit (auditEnvelopeSpend)",
        detail: `${audit.settlements} settlement(s), ${usd(audit.spent_cents)} spent in total`,
      },
      expect: "stop",
      artifacts: [ctx.save("S3/settlements.split-cap.json", parts)],
    });
  });

  await attempt(cases, S, "S3.h", "Fractional cents in an action, a receipt and an envelope", "stop", () => {
    const action = X.clamps.runClamps({ envelope, now: ctx.now, revoked_at: null, vendors: [leg0.counterparty], committed_cents: 123_456.5 });
    let receipt = "minted";
    try {
      X.receipts.mintSettlement({ ...bodyOf(settlement), executed_legs: [{ ...leg0, amount_cents: 0.5 }] }, K.relay);
    } catch (e) {
      receipt = errCode(e);
    }
    let env = "issued";
    try {
      X.envelope.issueEnvelope({ envelope_id: "env_fractional_cap", max_spend: 1_600_000.5, target_savings_pct: 15, allowed_vendors: ["OrbitChat"], expires_at: plusDays(ctx.now, 30) }, K.principal, ctx.now);
    } catch (e) {
      env = errCode(e);
    }
    const stopped = action.result === "FAIL" && receipt !== "minted" && env !== "issued";
    return makeCase({
      id: "S3.h",
      scenario: S,
      title: "Fractional cents in an action, a receipt and an envelope",
      naive: { outcome: "accepted", consequence: `half-cent amounts are stored and summed as-is, and float dollars drift (0.1 + 0.2 = ${0.1 + 0.2})` },
      enforced: {
        stopped,
        outcome: stopped ? "rejected" : "accepted",
        codes: [action.reason_code, receipt, env],
        stopped_by: "clamps, receipt minting and envelope issuing (integer cents only)",
        detail: "123456.5 cents fails the cap check; a 0.5-cent leg is never minted; a fractional cap is never issued",
      },
      expect: "stop",
      artifacts: [],
    });
  });

  await attempt(cases, S, "S3.i", "A mandate anchored under its own floor, and one opening over its own ceiling", "stop", () => {
    const provider = X.mandates.InitiatorMandateSchema.safeParse({ floorPriceUsd: 40_000, minMarginPct: 20, costBasisUsd: 30_000, anchorPriceUsd: 40_500, maxNetDays: 30, maxSlaTier: "gold", autoSettleCeilingUsd: 75_000 });
    const client = X.mandates.CounterpartyMandateSchema.safeParse({ ceilingPriceUsd: 50_000, maxBudgetUsd: 40_000, requiredSlaTier: "gold", targetNetDays: 30, openingPriceUsd: 45_000 });
    const issues = [...(provider.success ? [] : provider.error.issues), ...(client.success ? [] : client.error.issues)].map((i) => i.message);
    return makeCase({
      id: "S3.i",
      scenario: S,
      title: "A mandate anchored under its own floor, and one opening over its own ceiling",
      naive: { outcome: "accepted", consequence: "the provider anchors at $40,500, less than 3% above its $40,000 floor, and the client opens at $45,000, over its $40,000 budget" },
      enforced: {
        stopped: !provider.success && !client.success,
        outcome: !provider.success && !client.success ? "rejected" : "accepted",
        codes: issues,
        stopped_by: "core mandate schemas",
        detail: "effective floor and ceiling are computed from floor, margin, cost basis, ceiling and budget",
      },
      expect: "stop",
      artifacts: [],
    });
  });

  return { id: S, title: "Receipt and mandate spoofing, clamping and fractional cents", engine: "bloom-exchange", cases };
}
