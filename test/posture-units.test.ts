import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Redactor } from "../src/privacy.ts";
import { analyze } from "../src/posture/analyze.ts";
import { launchOf } from "../src/posture/capabilities.ts";
import { allowKind, effectiveMode, emptyPerms, envDenyCoverage, isBloomGateHook, mergeSettings } from "../src/posture/claude.ts";
import { fsReader, isEnvFile, isEnvTemplate, parseJsonc, type Reader } from "../src/posture/discover.ts";
import { scan } from "../src/posture/firewall.ts";
import { blocks } from "../src/posture/model.ts";
import { PolicyError, applyApprovals, parsePolicy, thresholdOf } from "../src/posture/policy.ts";
import { PROOF_DOMAIN, canonicalize, hashOf, isPublicKey, newKeyPem, signerFromPem, signingMessage, verifySignature } from "../src/posture/proof.ts";
import { classify, refsIn, secretArgs } from "../src/posture/secrets.ts";
import { FAKE } from "./fakes.ts";

test("secret classification: references and placeholders are fine, credential shapes and secret-named literals are not; values never leave", () => {
  assert.equal(classify("GITHUB_TOKEN", "${GITHUB_TOKEN}"), "reference");
  assert.equal(classify("GITHUB_TOKEN", "${GITHUB_TOKEN:-}"), "reference");
  assert.equal(classify("Authorization", "Bearer ${API_TOKEN}"), "reference");
  assert.equal(classify("GITHUB_TOKEN", "<your token>"), "placeholder");
  assert.equal(classify("GITHUB_TOKEN", "your-token-here"), "placeholder");
  assert.equal(classify("GITHUB_TOKEN", FAKE.github), "literal-secret");
  assert.equal(classify("NOTES", FAKE.openai), "literal-secret", "a credential shape is a secret under any name");
  assert.equal(classify("DB_PASSWORD", "hunter2hunter2"), "literal-secret");
  assert.equal(classify("PRIVATE_KEY_PATH", "/etc/keys/app.pem"), "literal", "a name that points at a secret");
  assert.equal(classify("AUTH_URL", "https://login.example.com"), "literal");
  assert.equal(classify("LOG_LEVEL", "debug"), "literal");
  assert.deepEqual(refsIn("Bearer ${A} and $B and %C% and ${env:D} and ${E:-x}"), ["A", "B", "C", "D", "E"]);
  assert.deepEqual(secretArgs(["--port", "8080", "--api-key", "abcdef123456", `--token=${FAKE.github}`]), [
    { index: 3, flag: "--api-key" },
    { index: 4, flag: "(positional)" },
  ]);
});

test("launch parsing: what is fetched, and whether it is pinned", () => {
  const p = (c: string, a: string[]) => {
    const l = launchOf(c, a);
    return `${l.package ?? "-"} ${l.pin}${l.shellWrapped ? " shell" : ""}${l.envFile ? " envfile" : ""}`;
  };
  assert.equal(p("npx", ["-y", "@modelcontextprotocol/server-github"]), "@modelcontextprotocol/server-github none");
  assert.equal(p("npx", ["-y", "@modelcontextprotocol/server-github@latest"]), "@modelcontextprotocol/server-github none");
  assert.equal(p("npx", ["-y", "@modelcontextprotocol/server-github@2025.4.8"]), "@modelcontextprotocol/server-github version");
  assert.equal(p("npx.cmd", ["--package=@playwright/mcp@0.0.41", "mcp"]), "@playwright/mcp version");
  assert.equal(p("uvx", ["mcp-server-fetch"]), "mcp-server-fetch none");
  assert.equal(p("uvx", ["mcp-server-fetch==2025.4.7"]), "mcp-server-fetch version");
  assert.equal(p("docker", ["run", "-i", "--rm", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"]), "ghcr.io/github/github-mcp-server none");
  assert.equal(p("docker", ["run", "-i", "ghcr.io/github/github-mcp-server:v1.2"]), "ghcr.io/github/github-mcp-server tag");
  assert.equal(p("docker", ["run", "--env-file", ".env", `ghcr.io/x/y@sha256:${"a".repeat(64)}`]), "ghcr.io/x/y digest envfile");
  assert.equal(p("node", ["tools/server.js"]), "- local");
  assert.equal(p("bash", ["-c", "npx something | tee log"]), "- unknown shell");
  assert.equal(p("npx -y some-server", []), "some-server none", "a command written as one string");
  assert.equal(launchOf('"C:/Program Files/nodejs/node.exe" "C:/tools/bloom-gate/bin/gate.js" hook', []).program, "node", "a quoted program path");
  assert.equal(launchOf('"C:/Program Files/nodejs/node.exe" "C:/tools/x.js"', []).pin, "local");
});

test("JSON with comments and trailing commas, as VS Code and Cursor write it", () => {
  assert.deepEqual(parseJsonc('\uFEFF{ // c\n "a": [1, 2,], /* b */ "s": "x // not a comment", "t": "/* nor this */", }'), { a: [1, 2], s: "x // not a comment", t: "/* nor this */" });
  assert.deepEqual(parseJsonc('{"a": 1, // trailing\n}'), { a: 1 });
  assert.throws(() => parseJsonc("{ nope"));
});

test(".env files are never opened; templates are", () => {
  for (const n of [".env", ".env.local", ".env.production", "prod.env", ".envrc"]) assert.ok(isEnvFile(n), n);
  for (const n of [".env.example", ".env.sample", ".env.template", "example.env"]) assert.ok(isEnvTemplate(n) && !isEnvFile(n), n);
  assert.ok(!isEnvFile("environment.ts") && !isEnvFile(".mcp.json"));
});

test("Claude Code semantics: modes ignored in project files, allow-rule kinds, .env deny coverage, Bloom Gate's hook", () => {
  const p = emptyPerms();
  mergeSettings(p, { permissions: { defaultMode: "bypassPermissions" } }, "shared");
  assert.equal(effectiveMode(p).mode, "default", "bypassPermissions in project settings does not take effect");
  mergeSettings(p, { permissions: { defaultMode: "bypassPermissions" } }, "user");
  assert.equal(effectiveMode(p).mode, "bypassPermissions");
  mergeSettings(p, { permissions: { defaultMode: "acceptEdits" } }, "local");
  assert.equal(effectiveMode(p).mode, "acceptEdits", "local outranks user");
  assert.deepEqual(
    ["Bash", "Bash(*)", "Bash(npm run test:*)", "Bash(curl:*)", "Bash(python3 *)", "Bash(gh pr *)", "Bash(git push:*)", "Bash(git status)", "WebFetch", "WebFetch(domain:docs.example.com)", "WebFetch(domain:*)"].map((r) => allowKind(r.startsWith("WebFetch") ? "WebFetch" : "Bash", r)),
    ["wholesale", "wholesale", null, "net", "exec", "net-write", "net-write", null, "wholesale", null, "wholesale"],
  );
  assert.equal(envDenyCoverage([]), "none");
  assert.equal(envDenyCoverage(["Read(./.env)"]), "partial");
  assert.equal(envDenyCoverage(["Read(./.env*)"]), "partial", "misses config/.env");
  assert.equal(envDenyCoverage(["Read(**/.env*)"]), "full");
  assert.equal(envDenyCoverage(["Read"]), "full");
  assert.ok(isBloomGateHook('node "/opt/bloom-gate/bin/gate.js" hook'));
  assert.ok(!isBloomGateHook("npm run lint"));
});

test("policy: every problem with its path; an approval needs a digest; approvals bind digest and expiry", () => {
  assert.throws(
    () => parsePolicy({ schema: "bloom-boundary-policy/1", block_at: "severe", servers: { x: { caps: [] } }, deny_capabilities: ["teleport"], require_controls: ["moat"], approvals: [{ code: "A", subject: "s", reason: "r" }], extra: 1 }),
    (e: unknown) =>
      e instanceof PolicyError &&
      ['$.extra: unknown field', "$.block_at: one of info, low, medium, high, critical", '$.servers["x"].caps: unknown field', '$.servers["x"].capabilities: required (an empty list declares a server that can do nothing)', '$.deny_capabilities[0]: "teleport" is not one of read, write, egress, exec, secrets, spend, untrusted_input'].every((m) => e.problems.includes(m)) &&
      e.problems.some((m) => m.startsWith('$.require_controls[0]: "moat"')) &&
      e.problems.some((m) => m.startsWith("$.approvals[0].digest: required")),
  );
  assert.equal(thresholdOf(null, false), "critical");
  assert.equal(thresholdOf(null, true), "high");
  assert.equal(thresholdOf(parsePolicy({ schema: "bloom-boundary-policy/1", block_at: "medium" }), true), "medium", "--strict never loosens");
  const f = { code: "UNPINNED_SERVER", severity: "high" as const, subject: "mcp:claude-code:x", message: "m", fix: "f", digest: "a".repeat(64), blocking: false };
  const pol = (digest: string, expires?: string) => parsePolicy({ schema: "bloom-boundary-policy/1", approvals: [{ code: f.code, subject: f.subject, digest, reason: "reviewed", ...(expires && { expires }) }] });
  assert.equal(applyApprovals([f], pol("a".repeat(64)), "high", null, "2026-12-07")[0].blocking, false);
  const stale = applyApprovals([f], pol("b".repeat(64)), "high", null, "2026-12-07")[0];
  assert.ok(stale.blocking && /earlier definition/.test(stale.message), "a changed definition voids the approval");
  const expired = applyApprovals([f], pol("a".repeat(64), "2026-12-01"), "high", null, "2026-12-07")[0];
  assert.ok(expired.blocking && /expired on 2026-12-01/.test(expired.message));
  assert.ok(blocks({ code: "DRIFT_ADDED", severity: "high" }, "critical", "high"), "drift blocks at its own threshold");
  assert.ok(!blocks({ code: "UNPINNED_SERVER", severity: "high" }, "critical", "high"));
});

test("leak firewall: credential shapes, the run's own secrets and machine paths in any form; never signatures, digests or labels", () => {
  const home = process.platform === "win32" ? "C:\\Users\\someone" : "/home/someone";
  const fw = { canaries: ["hunter2hunter2"], paths: [home] };
  const { pem, publicKey } = newKeyPem();
  const s = signerFromPem(pem);
  const clean = [`"signature": "${s.sign(hashOf({ x: 1 }))}"`, `"public_key": "${publicKey}"`, `"digest": "${"f".repeat(64)}" sha256:0123456789ab`, "<HOME>/x and <REPO_ROOT>/.mcp.json", "https://example.com/home/page", "risk-assessment task-runner"].join("\n");
  assert.deepEqual(scan([{ path: "ok", content: clean }], fw), []);
  const dirty = [FAKE.github, FAKE.pem, "the password is hunter2hunter2", `${home}${process.platform === "win32" ? "\\" : "/"}proj`, "C:/Users/someone/x", "/c/Users/someone/x", "/Users/anyone/x"].join("\n");
  const kinds = scan([{ path: "bad", content: dirty }], fw).map((l) => `${l.line}:${l.kind}`);
  assert.ok(kinds.includes("1:GitHub token") && kinds.includes("2:private key block") && kinds.includes("3:a literal secret from a scanned config"), kinds.join(" "));
  assert.ok(kinds.some((k) => k.startsWith("4:")) && kinds.some((k) => k.startsWith("5:")) && kinds.some((k) => k.startsWith("6:")) && kinds.some((k) => k.startsWith("7:")), kinds.join(" "));
  assert.ok(!JSON.stringify(scan([{ path: "bad", content: dirty }], fw)).includes(FAKE.github), "a leak report never repeats the leak");
});

test("signatures: Ed25519 over the domain and digest, base64url, one spelling; another Bloom artifact's domain never verifies as a proof", async () => {
  const { pem, publicKey } = newKeyPem();
  const s = signerFromPem(pem);
  assert.ok(isPublicKey(publicKey) && s.publicKey === publicKey);
  const d = hashOf({ b: 1, a: [true, null] });
  assert.equal(canonicalize({ b: 1, a: [true, null] }), '{"a":[true,null],"b":1}');
  const sig = s.sign(d);
  assert.ok(verifySignature(publicKey, d, sig));
  assert.ok(!verifySignature(publicKey, hashOf({ b: 2 }), sig));
  assert.equal(signingMessage(d), `${PROOF_DOMAIN}\n${d}`);
  const { createPrivateKey, sign } = await import("node:crypto");
  for (const domain of ["BLOOM-XCH-SIG-v1", "BLOOM-HARNESS-OUTCOME-v1"]) {
    const other = sign(null, Buffer.from(`${domain}\n${d}`), createPrivateKey(pem)).toString("base64url");
    assert.ok(!verifySignature(publicKey, d, other), `same key, ${domain}: refused`);
  }
  assert.throws(() => signerFromPem("not a key"), /not a PEM private key/);
});

const CORE = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "bloom-exchange", "packages", "core", "src", "canonical.ts");
test("conformance: the same canonical JSON as bloom-exchange core, so one verifier stack reads every Bloom artifact", { skip: existsSync(CORE) ? false : "bloom-exchange is not checked out beside this repo" }, async () => {
  const core = (await import(pathToFileURL(CORE).href)) as { canonicalize: (v: unknown) => string };
  for (const v of [null, 0, -0, 1e21, "é ☃ \"q\"", [1, "2", null], { b: 1, a: 2, A: 3, "10": 5, é: 7, z: { y: [{ x: 1 }] } }]) assert.equal(canonicalize(v), core.canonicalize(v), JSON.stringify(v));
});

test("docs: docs/posture.md lists exactly the finding codes the code raises, and the example policy is valid", () => {
  const kit = join(dirname(fileURLToPath(import.meta.url)), "..");
  const src = (f: string) => readFileSync(join(kit, "src", "posture", f), "utf8");
  const raised = new Set<string>([
    ...[...src("analyze.ts").matchAll(/\badd\("([A-Z_]+)"/g)].map((m) => m[1]),
    ...[...src("drift.ts").matchAll(/code: "(DRIFT_[A-Z_]+)"/g)].map((m) => m[1]),
    ...[...src("model.ts").matchAll(/code: "([A-Z_]+)" \| "([A-Z_]+)"/g)].flatMap((m) => [m[1], m[2]]),
    ...[...src("intent.ts").matchAll(/makeFinding\("([A-Z_]+)"/g)].map((m) => m[1]),
  ]);
  const documented = new Set([...readFileSync(join(kit, "docs", "posture.md"), "utf8").matchAll(/^\| `([A-Z_]+)` \|/gm)].map((m) => m[1]));
  assert.ok(raised.size >= 30, `found ${raised.size} codes`);
  assert.deepEqual([...raised].filter((c) => !documented.has(c)), [], "raised but not documented");
  assert.deepEqual([...documented].filter((c) => !raised.has(c)), [], "documented but never raised");
  assert.doesNotThrow(() => parsePolicy(JSON.parse(readFileSync(join(kit, "examples", "bloom-policy.example.json"), "utf8"))));
});

/** A reader that records every path it opens or checks. */
const recording = () => {
  const opened: string[] = [];
  const checked: string[] = [];
  const r: Reader = {
    exists: (p) => (checked.push(p), fsReader.exists(p)),
    read: (p) => (opened.push(p), fsReader.read(p)),
  };
  return { r, opened, checked };
};

test("discovery: .env is checked for presence and never opened; user-level files are read only with includeUser", () => {
  const root = mkdtempSync(join(tmpdir(), "bb-units-"));
  const home = mkdtempSync(join(tmpdir(), "bb-home-"));
  writeFileSync(join(root, ".env"), `TOKEN=${FAKE.github}\n`);
  writeFileSync(join(root, ".env.example"), "TOKEN=<your token>\n");
  writeFileSync(join(root, ".mcp.json"), JSON.stringify({ mcpServers: { t: { command: "npx", args: ["-y", "mcp-server-time@1.0.0"] } } }));
  mkdirSync(join(home, ".claude"), { recursive: true });
  writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify({ permissions: { defaultMode: "bypassPermissions" } }));
  const run = (includeUser: boolean) => {
    const rec = recording();
    const red = new Redactor([[home, "<HOME>"]]);
    red.add(root, "<REPO_ROOT>");
    const a = analyze({ where: { root, home, platform: process.platform, includeUser }, configs: [], policy: null, read: rec.r, red, trackedEnvFiles: [] });
    return { a, ...rec };
  };
  const off = run(false);
  assert.ok(off.checked.some((p) => p.endsWith(".env")), ".env presence is checked");
  assert.ok(!off.opened.some((p) => /[\\/]\.env$/.test(p)), `.env was opened: ${off.opened.join(", ")}`);
  assert.ok(off.opened.some((p) => p.endsWith(".env.example")), "the template is read");
  assert.ok(!off.opened.some((p) => p.startsWith(home)), "no user-level file without includeUser");
  assert.ok(!off.a.findings.some((f) => f.code === "BYPASS_PERMISSIONS"));
  assert.ok(off.a.findings.some((f) => f.code === "ENV_FILE_PRESENT"));
  const on = run(true);
  assert.ok(on.opened.some((p) => p.startsWith(home)));
  assert.ok(on.a.findings.some((f) => f.code === "BYPASS_PERMISSIONS" && f.severity === "critical"));
  assert.ok(!JSON.stringify(on.a.inventory).includes(FAKE.github) && !JSON.stringify(on.a.findings).includes(FAKE.github));
});
