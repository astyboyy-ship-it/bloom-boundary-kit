/**
 * Secret-safe classification. A config value is classified in memory as a reference, a placeholder or a literal
 * credential; the value itself is never returned, printed, hashed into a digest or written. `.env` files are never
 * opened at all (see discover.ts).
 */

// Not preceded by a token character, so a pattern never fires inside a longer base64url string (a signature).
const B = "(?<![A-Za-z0-9_-])";

/** Shapes of real credentials. Used to classify config values and, as the leak firewall, on every output. */
export const TOKEN_PATTERNS: { name: string; re: RegExp }[] = [
  { name: "private key block", re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/ },
  { name: "GitHub token", re: new RegExp(`${B}(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})`) },
  { name: "API key (sk-)", re: new RegExp(`${B}sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}`) },
  { name: "AWS access key id", re: /(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])/ },
  { name: "Slack token", re: new RegExp(`${B}xox[abposr]-[A-Za-z0-9-]{10,}`) },
  { name: "Google API key", re: new RegExp(`${B}AIza[0-9A-Za-z_-]{35}`) },
  { name: "Stripe key", re: new RegExp(`${B}(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}`) },
  { name: "npm token", re: new RegExp(`${B}npm_[A-Za-z0-9]{36}`) },
  { name: "GitLab token", re: new RegExp(`${B}glpat-[A-Za-z0-9_-]{20,}`) },
  { name: "Hugging Face token", re: new RegExp(`${B}hf_[A-Za-z]{30,}`) },
  { name: "JWT", re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
  { name: "bearer credential", re: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}/ },
  { name: "credential in URL", re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@<>"']+:[^\s/@<>"']+@/i },
];

export const looksLikeToken = (s: string): boolean => TOKEN_PATTERNS.some((p) => p.re.test(s));

/** A name that holds a credential by convention: GITHUB_TOKEN, OPENAI_API_KEY, DB_PASSWORD, Authorization. */
const SECRET_NAME = /(TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTHORIZATION|COOKIE|(^|_)PAT($|_)|(^|_)AUTH($|_))/i;
// Names that point at a secret rather than hold one: TOKEN_URL, PRIVATE_KEY_PATH, CREDENTIALS_FILE.
const POINTER_NAME = /_(PATH|FILE|DIR|URL|URI|ENDPOINT|HOST|PORT|REGION|NAME|USER|USERNAME|TYPE|MODE|HELPER)$/i;
export const isSecretName = (name: string): boolean => SECRET_NAME.test(name) && !POINTER_NAME.test(name);
const PATH_OR_URL = /^(?:https?:\/\/[^\s@]+|\.{0,2}\/[^\s]*|~\/[^\s]*|[A-Za-z]:[\\/][^\n]*)$/;

const REF = /\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%|\$\{input:[^}]+\}/g;

/** Environment variable names a value references: ${VAR}, ${VAR:-default}, $VAR, %VAR%, ${env:VAR}. */
export function refsIn(value: string): string[] {
  const out: string[] = [];
  for (const m of value.matchAll(REF)) {
    const name = m[1] ?? m[2] ?? m[3];
    if (name) out.push(name);
  }
  return out;
}

const PLACEHOLDER = /^(?:<[^>]*>|\[[^\]]*\]|your[-_ ].*|.*[-_ ]here|x{3,}|\.{3}|\*+|changeme|replace[-_ ]?me|todo|tbd|dummy|example|sample|none|null|undefined|false|true|\d{1,6})$/i;

export type ValueClass = "empty" | "reference" | "placeholder" | "literal-secret" | "literal";

/**
 * How a config value should be treated. A literal is a secret when it has a credential's shape, or when its name
 * says it is one and it is long enough to be real. A value that interpolates any reference counts as a reference
 * (`Bearer ${TOKEN}`), unless a credential shape is also written out in it.
 */
export function classify(name: string, value: string): ValueClass {
  const v = value.trim();
  if (!v) return "empty";
  if (looksLikeToken(v)) return "literal-secret";
  if (/\$\{|\$[A-Za-z_]|%[A-Za-z_][A-Za-z0-9_]*%/.test(v)) return "reference";
  if (PLACEHOLDER.test(v)) return "placeholder";
  if (isSecretName(name) && v.length >= 8 && !PATH_OR_URL.test(v)) return "literal-secret";
  return "literal";
}

/** Secret-looking arguments: `--token=abc...`, or `--api-key abc...` (the value is the next argument). */
const SECRET_FLAG = /^--?([A-Za-z][A-Za-z0-9_-]*)(?:=(.*))?$/;
export function secretArgs(args: string[]): { index: number; flag: string }[] {
  const out: { index: number; flag: string }[] = [];
  args.forEach((a, i) => {
    if (looksLikeToken(a)) {
      out.push({ index: i, flag: "(positional)" });
      return;
    }
    const m = SECRET_FLAG.exec(a);
    if (!m || !isSecretName(m[1].replace(/-/g, "_"))) return;
    const value = m[2] ?? args[i + 1];
    if (value !== undefined && !value.startsWith("-") && classify(m[1].replace(/-/g, "_"), value) === "literal-secret") out.push({ index: m[2] !== undefined ? i : i + 1, flag: `--${m[1]}` });
  });
  return out;
}
