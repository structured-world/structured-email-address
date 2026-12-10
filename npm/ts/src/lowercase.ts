// Rust's `str::to_lowercase`, on the Rust toolchain's Unicode tables rather
// than the JavaScript engine's, which can be on another Unicode version.

import { LOWERCASE } from "../generated/lowercase-data.js";

let table: Map<number, string> | undefined;

/** Decode the generated table on first use. */
function mappings(): Map<number, string> {
  if (table !== undefined) return table;
  table = new Map();
  for (const entry of LOWERCASE.split(",")) {
    const colon = entry.indexOf(":");
    const source = parseInt(entry.slice(0, colon), 16);
    const target = entry
      .slice(colon + 1)
      .split(" ")
      .map((hex) => String.fromCodePoint(parseInt(hex, 16)))
      .join("");
    table.set(source, target);
  }
  return table;
}

const SIGMA = 0x3a3;
const CASE_IGNORABLE = /\p{Case_Ignorable}/u;
const CASED = /\p{Cased}/u;

/** Whether, skipping case-ignorable characters, the next one is cased. */
function caseIgnorableThenCased(chars: Iterable<string>): boolean {
  for (const ch of chars) {
    if (!CASE_IGNORABLE.test(ch)) return CASED.test(ch);
  }
  return false;
}

/**
 * Lowercase as `str::to_lowercase` does: each character by its mapping, and a
 * capital sigma as final `ς` when it ends a word (Unicode Final_Sigma: a cased
 * letter before it and none after it, case-ignorable characters skipped).
 */
export function toLowerCase(input: string): string {
  const map = mappings();
  const chars = Array.from(input);
  let out = "";
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    const cp = ch.codePointAt(0)!;
    if (cp === SIGMA) {
      const final = caseIgnorableThenCased(chars.slice(0, i).reverse()) && !caseIgnorableThenCased(chars.slice(i + 1));
      out += final ? "ς" : "σ";
    } else {
      out += map.get(cp) ?? ch;
    }
  }
  return out;
}
