import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

import { DEFAULT_PSL_URL } from "@structured-world/structured-public-domains/tiny";
import { describe, expect, it } from "vitest";

import { contract } from "../../shared/test/contract.js";
import * as ts from "./index.js";
import { toLowerCase } from "./lowercase.js";

// The trie shipped in the structured-public-domains package, served without a
// network so the suite runs offline.
const require = createRequire(import.meta.url);
const pslPath = require.resolve("@structured-world/structured-public-domains/psl.bin");
const psl = readFileSync(pslPath);

contract("ts", {
  ...ts,
  init: () => ts.init({ psl: { fetch: async () => new Response(psl), cache: false } }),
});

describe("ts: lowercase", () => {
  // Normalization lowercases an untrusted local part before its length is
  // checked, so the final-sigma context must be found without copying the
  // input per sigma: 50,000 of them took seconds when each copied its context.
  it("lowercases a long run of capital sigmas in linear time", () => {
    const start = performance.now();
    const lower = toLowerCase("Σ".repeat(50_000));
    expect(performance.now() - start).toBeLessThan(500);
    expect(lower).toBe(`${"σ".repeat(49_999)}ς`);
  });

  // Final_Sigma as `str::to_lowercase`: case-ignorable characters are skipped
  // on both sides, and only a sigma ending a cased word becomes `ς`.
  it("applies final sigma across case-ignorable characters", () => {
    expect(toLowerCase("ΟΔΟΣ")).toBe("οδος");
    expect(toLowerCase("ΟΔΟΣ'")).toBe("οδος'");
    expect(toLowerCase("ΟΔΟΣ'Α")).toBe("οδοσ'α");
    expect(toLowerCase("Σ")).toBe("σ");
    expect(toLowerCase("'Σ")).toBe("'σ");
  });

  // The rule's cased and case-ignorable classes come from the crate's
  // tables too: U+A7DD is cased there but not to a Unicode 17 engine, so a
  // sigma after it ends a word as it does in Rust.
  it("finds the final-sigma context on the crate's Unicode tables", () => {
    expect(toLowerCase("꟝Σ")).toBe("ɷς");
  });
});

describe("ts: default trie source", () => {
  // structured-public-domains publishes a data release almost daily, and its
  // loader's default URL tracks the newest one. A URL pinned to the build-time
  // release would freeze the list until this package is released again.
  it("fetches from the loader's default URL, which tracks the newest release", async () => {
    const urls: string[] = [];
    // `force`: the contract suite above has already loaded a trie.
    await ts.init({
      psl: {
        cache: false,
        force: true,
        fetch: async (url) => {
          urls.push(String(url));
          return new Response(psl);
        },
      },
    });
    expect(urls).toEqual([DEFAULT_PSL_URL]);
  });
});
