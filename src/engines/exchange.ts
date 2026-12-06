import { join } from "node:path";
import { pathToFileURL } from "node:url";

/**
 * Bloom Exchange, loaded from its own checkout at run time: the real Scout evidence chain, deal room and brief, and
 * core's Shield firewall and mandate schemas. Nothing is copied. Shield and the mandate schemas load from core's
 * build, exactly as Scout itself loads them (`@bloom-exchange/core/*` resolves to `packages/core/dist`), so the kit
 * tests the code Scout runs. The types come from the same files (tsconfig `@exchange/*`), so an engine contract
 * change fails the kit's typecheck.
 */
export type Exchange = {
  pilot: typeof import("@exchange/packages/scout/src/scout/pilot.ts");
  keys: typeof import("@exchange/packages/scout/src/evidence/keys.ts");
  envelope: typeof import("@exchange/packages/scout/src/evidence/envelope.ts");
  clamps: typeof import("@exchange/packages/scout/src/evidence/clamps.ts");
  receipts: typeof import("@exchange/packages/scout/src/evidence/receipts.ts");
  verify: typeof import("@exchange/packages/scout/src/evidence/verify.ts");
  revocation: typeof import("@exchange/packages/scout/src/evidence/revocation.ts");
  hash: typeof import("@exchange/packages/scout/src/evidence/hash.ts");
  normalize: typeof import("@exchange/packages/scout/src/normalize.ts");
  sanitize: typeof import("@exchange/packages/scout/src/scout/sanitize.ts");
  flags: typeof import("@exchange/packages/scout/src/flags.ts");
  firewall: typeof import("@exchange/packages/core/dist/firewall.js");
  mandates: typeof import("@exchange/packages/core/dist/types.js");
};

export async function loadExchange(dir: string): Promise<Exchange> {
  const load = (p: string): Promise<unknown> => import(pathToFileURL(join(dir, ...p.split("/"))).href);
  const scout = (p: string) => load(`packages/scout/src/${p}`);
  const [pilot, keys, envelope, clamps, receipts, verify, revocation, hash, normalize, sanitize, flags, firewall, mandates] = await Promise.all([
    scout("scout/pilot.ts"),
    scout("evidence/keys.ts"),
    scout("evidence/envelope.ts"),
    scout("evidence/clamps.ts"),
    scout("evidence/receipts.ts"),
    scout("evidence/verify.ts"),
    scout("evidence/revocation.ts"),
    scout("evidence/hash.ts"),
    scout("normalize.ts"),
    scout("scout/sanitize.ts"),
    scout("flags.ts"),
    load("packages/core/dist/firewall.js"),
    load("packages/core/dist/types.js"),
  ]);
  return { pilot, keys, envelope, clamps, receipts, verify, revocation, hash, normalize, sanitize, flags, firewall, mandates } as Exchange;
}
