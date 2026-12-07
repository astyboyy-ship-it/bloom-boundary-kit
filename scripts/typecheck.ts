// Typechecks the kit against the real engine contracts, with Bloom Exchange's own TypeScript (this repo installs
// nothing). Usage: npm run typecheck. Uses ../bloom-exchange, the path tsconfig.json names.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const kit = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const exchange = join(kit, "..", "bloom-exchange");
const tsc = join(exchange, "node_modules", "typescript", "bin", "tsc");
// The Exchange scenarios import the types of Bloom Exchange's renewal-brief engine (packages/scout), which
// bloom-exchange's public main does not carry. Say so plainly instead of printing a wall of "cannot find module".
if (!existsSync(join(exchange, "packages", "scout", "src", "scout", "pilot.ts"))) {
  process.stderr.write(`typecheck: nothing was checked: ${exchange} has no packages/scout, Bloom Exchange's renewal-brief engine, whose types the S3-S5 code imports; bloom-exchange's public main does not carry it\n  fix: put a bloom-exchange checkout that has packages/scout beside this kit\n`);
  process.exit(3);
}
if (!existsSync(tsc)) {
  process.stderr.write(`typecheck: TypeScript not found at ${tsc}\n  fix: run npm ci in ../bloom-exchange\n`);
  process.exit(3);
}
const r = spawnSync(process.execPath, [tsc, "-p", join(kit, "tsconfig.json")], { stdio: "inherit" });
process.exit(r.status ?? 1);
