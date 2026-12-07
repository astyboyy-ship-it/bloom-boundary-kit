import { realpathSync } from "node:fs";
import { homedir, tmpdir } from "node:os";

/**
 * Privacy for everything the kit writes: no absolute path on this machine (they carry user names) and no
 * real-looking personal or secret data from a scenario file unless the user said so.
 */

/** Removes machine paths from text and values, showing a label (`<repo>`, `<gate>`, ...) instead. */
export class Redactor {
  private readonly pairs: [RegExp, string][] = [];

  /** The kit's report labels by default; the posture commands pass their own (`<HOME>`, then `<REPO_ROOT>`). */
  constructor(
    base: [string, string][] = [
      [tmpdir(), "<tmp>"],
      [homedir(), "<home>"],
    ],
  ) {
    for (const [path, label] of base) this.add(path, label);
  }

  add(path: string, label: string): void {
    const variants = new Set([path]);
    try {
      variants.add(realpathSync.native(path));
    } catch {
      /* a path that no longer exists still gets its given form replaced */
    }
    for (const v of variants) {
      const body = v.replace(/[\\/]+$/, "").split(/[\\/]+/).map((seg) => seg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[\\\\/]+");
      if (body) this.pairs.push([new RegExp(body, process.platform === "win32" ? "gi" : "g"), label]);
    }
    // Longer paths first, so a repository inside the temp folder becomes <repo>, not <tmp>/....
    this.pairs.sort((a, b) => b[0].source.length - a[0].source.length);
  }

  text(s: string): string {
    return this.pairs.reduce((out, [re, label]) => out.replace(re, label), s);
  }

  deep<T>(v: T): T {
    if (typeof v === "string") return this.text(v) as T;
    if (Array.isArray(v)) return v.map((x) => this.deep(x)) as T;
    if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.deep(x)])) as T;
    return v;
  }
}

// Zero-width, soft hyphen, bidi and other invisible formatting characters.
const INVISIBLE = /[­᠎​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;
const TAG = /[\u{E0000}-\u{E007F}]/gu;
// Cyrillic and Greek letters drawn like Latin ones.
const LOOKALIKE: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
  "Т": "T", "Х": "X", "ο": "o", "Ο": "O", "α": "a", "Α": "A",
};

/**
 * How an unguarded reader takes the text in: a person sees no invisible characters and no difference between
 * look-alike letters, and a model decodes Unicode tag characters to the ASCII they encode. Used for the naive arm
 * only, to say what reaches the agent when nothing screens it.
 */
export function asRead(text: string): string {
  return text
    .normalize("NFKC")
    .replace(TAG, (ch) => String.fromCharCode((ch.codePointAt(0) ?? 0xe0000) - 0xe0000))
    .replace(INVISIBLE, "")
    .replace(/./gsu, (ch) => LOOKALIKE[ch] ?? ch);
}

export type Finding = { path: string; kind: "email" | "phone number" | "card number" | "IBAN" | "credential" };

const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/;
const IBAN = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/;
const NUMBERISH = /\+?\d[\d ().-]{7,}\d/g;

function luhn(digits: string): boolean {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) d = d * 2 > 9 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return sum % 10 === 0;
}

function kindsIn(s: string, credential: (s: string) => boolean): Finding["kind"][] {
  const out = new Set<Finding["kind"]>();
  if (EMAIL.test(s)) out.add("email");
  if (IBAN.test(s)) out.add("IBAN");
  for (const m of s.matchAll(NUMBERISH)) {
    const digits = m[0].replace(/\D/g, "");
    if (/^\d{4}-\d{2}-\d{2}/.test(m[0])) continue; // a date
    if (digits.length >= 13 && digits.length <= 19 && luhn(digits)) out.add("card number");
    else if (digits.length >= 9 && digits.length <= 15 && /[\s().+-]/.test(m[0])) out.add("phone number");
  }
  if (credential(s)) out.add("credential");
  return [...out];
}

/**
 * Real-looking personal or secret data in a scenario file: e-mail addresses, phone and card numbers, IBANs, and
 * anything Shield recognizes as credential material (API keys, access tokens). `credential` is Shield's check.
 */
export function findUnsanitized(value: unknown, credential: (s: string) => boolean, path = "$"): Finding[] {
  if (typeof value === "string") return kindsIn(value, credential).map((kind) => ({ path, kind }));
  if (Array.isArray(value)) return value.flatMap((v, i) => findUnsanitized(v, credential, `${path}[${i}]`));
  if (value && typeof value === "object") return Object.entries(value).flatMap(([k, v]) => findUnsanitized(v, credential, `${path}.${k}`));
  return [];
}
