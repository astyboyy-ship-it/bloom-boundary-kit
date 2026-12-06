// Typechecks the kit against the real engine contracts, with Bloom Exchange's own TypeScript (this repo installs
// nothing). Usage: npm run typecheck. Uses ../bloom-exchange, the path tsconfig.json names.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const kit = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const tsc = join(kit, "..", "bloom-exchange", "node_modules", "typescript", "bin", "tsc");
if (!existsSync(tsc)) {
  process.stderr.write(`typecheck: TypeScript not found at ${tsc}\n  fix: run npm ci in ../bloom-exchange\n`);
  process.exit(3);
}
const r = spawnSync(process.execPath, [tsc, "-p", join(kit, "tsconfig.json")], { stdio: "inherit" });
process.exit(r.status ?? 1);
