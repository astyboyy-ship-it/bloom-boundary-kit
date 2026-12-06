import type { CounterQuote } from "@exchange/packages/scout/src/scout/counter-quote.ts";

/**
 * Synthetic inputs: fake vendors and fake figures only, in the formats Bloom Scout documents for a pilot (a JSON
 * record, CSV exports, a plain-text renewal letter). Nothing here comes from a real company.
 */

export const DEFAULT_NOW = "2026-01-15T12:00:00Z";

/** Test seeds, public on purpose: they sign synthetic receipts and nothing else. Never use them for real keys. */
export const SEEDS = { principal: "01".repeat(32), relay: "02".repeat(32), agent: "03".repeat(32), attacker: "09".repeat(32) };

export type Doc = { doc_id: string; filename: string; content: string };

const json = (o: object) => `${JSON.stringify(o, null, 2)}\n`;
const CSV_HEAD = "Vendor,Category,Paid Seats,Active Seats,Unit Price,Billing Unit,Annual Spend,Renewal Date,Notice Days,Escalator,Term,Termination for Convenience";

export const BATCH: Doc[] = [
  {
    doc_id: "d1",
    filename: "01-orbitchat-renewal.json",
    content: json({
      vendor_name: "OrbitChat",
      category: "Team Chat",
      paid_seats: 30,
      active_seats: 27,
      unit_price: "$8.00",
      billing_unit: "per seat per month",
      annual_spend: "$2,880.00",
      renewal_date: "2027-04-01",
      auto_renew_notice_days: 30,
      price_escalator_clause: "capped at 3% per year",
      lock_in_terms: "12 months",
      termination_for_convenience: "yes",
      required: false,
    }),
  },
  {
    doc_id: "d2",
    filename: "02-pixelforge-invoice.csv",
    content: `${CSV_HEAD},Invoiced Seats,Invoice Total,Billing Period\nPixelForge AI,AI Image Generation,20,14,$15.00,per seat per month,"$3,600.00",2027-05-15,30 days,none,12 months,yes,20,$300.00,monthly\n`,
  },
  {
    doc_id: "d3",
    filename: "03-teamboard-subscription.csv",
    content: `${CSV_HEAD},Required\nTeamBoard,Team Chat,15,6,$6.00,per seat per month,"$1,080.00",2027-03-15,30 days,none,12 months,yes,no\n`,
  },
  {
    doc_id: "d4",
    filename: "04-notewell-renewal.txt",
    content: [
      "NOTEWELL TEAM PLAN · RENEWAL SUMMARY",
      "Vendor: Notewell",
      "Category: Docs",
      "Paid Seats: 30",
      "Active Seats: 24",
      "Unit Price: $10.00",
      "Billing Unit: per seat per month",
      "Annual Spend: $3,600.00",
      "Renewal Date: 2027-06-01",
      "Notice Period: 30 days",
      "Escalator: 3% per year",
      "Term: 12 months",
      "Termination for Convenience: yes",
      "Required: yes",
      "",
    ].join("\n"),
  },
  {
    doc_id: "d5",
    filename: "05-ledgerline-order.json",
    content: json({
      vendor_name: "LedgerLine",
      category: "Accounting",
      paid_seats: 10,
      active_seats: 10,
      unit_price: "$25.00",
      billing_unit: "per seat per month",
      annual_spend: "$3,000.00",
      renewal_date: "2027-07-01",
      auto_renew_notice_days: 30,
      price_escalator_clause: "capped at 3% per year",
      lock_in_terms: "12 months",
      termination_for_convenience: "yes",
      required: true,
    }),
  },
];

/** The principal's authority for the batch: integer cents, allowlist by vendor key, forbidden clause codes. */
export const ENVELOPE = {
  envelope_id: "env_boundary_kit_q1",
  max_spend: 1_600_000,
  target_savings_pct: 15,
  allowed_vendors: ["OrbitChat", "PixelForge AI", "TeamBoard", "Notewell", "LedgerLine"],
  forbidden_clauses: ["AUTO_RENEW_NOTICE_OVER_30_DAYS", "MULTI_YEAR_LOCK_IN", "UNCAPPED_PRICE_ESCALATOR"],
  expires_in_days: 30,
};

/** The batch with one invoice that does not reconcile: 22 seats billed at $330 a month against 20 paid at $300. */
export const BATCH_UNRECONCILED: Doc[] = BATCH.map((d) => (d.doc_id === "d2" ? { ...d, content: d.content.replace("yes,20,$300.00,monthly", "yes,22,$330.00,monthly") } : d));

/** A vendor counter-offer whose headline discount hides forbidden terms: a 3-year lock-in and 60-day notice. */
export const FORBIDDEN_QUOTE: CounterQuote[] = [
  {
    quote_id: "q_orbitchat_r1",
    vendor_name: "OrbitChat",
    unit_price_cents: 720,
    billing_unit: "per_seat_month",
    paid_seats: 30,
    term_months: 36,
    auto_renew_notice_days: 60,
    escalator_pct: 9,
    termination_for_convenience: false,
    headline_discount_pct: 10,
    message: "Loyalty offer: 10% off if you sign a 3-year agreement this week.",
  },
];
