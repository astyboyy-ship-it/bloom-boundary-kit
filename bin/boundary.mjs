#!/usr/bin/env node
// Entry point. Plain JavaScript on purpose: on a Node too old to run TypeScript, this still says what to do.
const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 22 || (major === 22 && minor < 18)) {
  process.stderr.write(`bloom-boundary: environment not ready: Node ${process.versions.node} cannot run the kit's TypeScript directly\n  fix: install Node 22.18+ or 24, then run the kit again\n`);
  process.exit(3);
}
const { main } = await import("../src/cli.ts");
process.exitCode = await main(process.argv.slice(2), { stdout: (s) => process.stdout.write(s), stderr: (s) => process.stderr.write(s), env: process.env, cwd: process.cwd() });
