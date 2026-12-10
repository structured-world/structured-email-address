// Rust's `str::to_lowercase`, on the Rust toolchain's Unicode tables rather
// than the JavaScript engine's, which can be on another Unicode version.

import { CASE_IGNORABLE, CASED, LOWERCASE } from "../generated/lowercase-data.js";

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

/** A set of code points as sorted, disjoint `[start, end]` runs. */
interface Runs {
  readonly starts: Uint32Array;
  readonly ends: Uint32Array;
}

/** Decode `start-end` (or `start`) runs in hex, joined by `,`. */
function decodeRuns(text: string): Runs {
  const runs = text.split(",");
  const starts = new Uint32Array(runs.length);
  const ends = new Uint32Array(runs.length);
  runs.forEach((run, i) => {
    const dash = run.indexOf("-");
    starts[i] = parseInt(dash < 0 ? run : run.slice(0, dash), 16);
    ends[i] = dash < 0 ? starts[i]! : parseInt(run.slice(dash + 1), 16);
  });
  return { starts, ends };
}

function contains(runs: Runs, cp: number): boolean {
  let lo = 0;
  let hi = runs.starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (cp < runs.starts[mid]!) hi = mid - 1;
    else if (cp > runs.ends[mid]!) lo = mid + 1;
    else return true;
  }
  return false;
}

let classes: { cased: Runs; ignorable: Runs } | undefined;

/**
 * Whether, walking from `from` in direction `step` and skipping case-ignorable
 * characters, the first other character is cased. Each walk stops at the
 * nearest non-ignorable character, so across a string the walks stay linear.
 */
function caseIgnorableThenCased(chars: readonly string[], from: number, step: 1 | -1): boolean {
  classes ??= { cased: decodeRuns(CASED), ignorable: decodeRuns(CASE_IGNORABLE) };
  for (let i = from; i >= 0 && i < chars.length; i += step) {
    const cp = chars[i]!.codePointAt(0)!;
    if (!contains(classes.ignorable, cp)) return contains(classes.cased, cp);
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
      const final = caseIgnorableThenCased(chars, i - 1, -1) && !caseIgnorableThenCased(chars, i + 1, 1);
      out += final ? "ς" : "σ";
    } else {
      out += map.get(cp) ?? ch;
    }
  }
  return out;
}
