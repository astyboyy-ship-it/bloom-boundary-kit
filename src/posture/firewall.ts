import { TOKEN_PATTERNS } from "./secrets.ts";

/**
 * The pre-write leak firewall. Every artifact (the packet, the proof, the JSON or terminal output) is scanned in
 * full, after redaction and before anything is written. One hit anywhere and nothing is written: the run aborts
 * with exit 4 and names the artifact, the line and the kind of leak, never the matched text.
 *
 * It checks three things: credential shapes; the exact literal secrets this run saw in configs (kept in memory
 * only); and machine paths, meaning this home folder and workspace in any slash style, plus any user-home path.
 */
export type Leak = { artifact: string; line: number; kind: string };
export type FirewallInput = { canaries: string[]; paths: string[] };

const GENERIC_HOME: { name: string; re: RegExp }[] = [
  { name: "Windows user path", re: /\b[A-Za-z]:[\\/]+Users[\\/]+(?!<)[^\\/\s"'<>]+/i },
  { name: "macOS user path", re: /(?<![\w.:/-])\/Users\/(?!<)[^/\s"'<>]+/ },
  { name: "Linux home path", re: /(?<![\w.:/-])\/home\/(?!<)[^/\s"'<>]+/ },
  { name: "MSYS user path", re: /(?<![\w.:/-])\/[a-z]\/Users\/(?!<)[^/\s"'<>]+/i },
];

const pathRe = (p: string): RegExp | null => {
  const segs = p.replace(/[\\/]+$/, "").split(/[\\/]+/).filter(Boolean);
  if (segs.length < 2) return null; // a drive or the file system root alone is not a leak
  const esc = segs.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  if (/^[A-Za-z]:$/.test(segs[0])) {
    // C:\Users\x, C:/Users/x and the MSYS form /c/Users/x
    const rest = esc.slice(1).join("[\\\\/]+");
    return new RegExp(`(?:${esc[0]}|/${segs[0][0]})[\\\\/]+${rest}`, "i");
  }
  return new RegExp(`/${esc.join("[\\\\/]+")}`);
};

export function scan(artifacts: { path: string; content: string }[], inp: FirewallInput): Leak[] {
  const leaks: Leak[] = [];
  const canaries = inp.canaries.filter((c) => c.length >= 6);
  const paths = inp.paths.map(pathRe).filter((r): r is RegExp => r !== null);
  for (const a of artifacts) {
    a.content.split("\n").forEach((line, i) => {
      const hit = (kind: string) => leaks.push({ artifact: a.path, line: i + 1, kind });
      for (const p of TOKEN_PATTERNS) if (p.re.test(line)) hit(p.name);
      if (canaries.some((c) => line.includes(c))) hit("a literal secret from a scanned config");
      if (paths.some((re) => re.test(line))) hit("a machine path");
      else for (const p of GENERIC_HOME) if (p.re.test(line)) hit(p.name);
    });
  }
  return leaks;
}

export class LeakBlocked extends Error {
  readonly leaks: Leak[];
  constructor(leaks: Leak[]) {
    super(`the leak firewall stopped the write: ${leaks.length} finding${leaks.length > 1 ? "s" : ""}`);
    this.leaks = leaks;
  }
}

export function assertClean(artifacts: { path: string; content: string }[], inp: FirewallInput): void {
  const leaks = scan(artifacts, inp);
  if (leaks.length) throw new LeakBlocked(leaks);
}
