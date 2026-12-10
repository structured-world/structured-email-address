// Generate generated/confusables-data.ts and generated/lowercase-data.ts from the
// Rust crate's Unicode tables, so the TypeScript port reads the same data as
// the Rust one instead of the JavaScript engine's.
// Runs on every build; the output is never committed.
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url)); // npm/ts/scripts
const repo = join(here, "..", "..", "..");
const outDir = join(here, "..", "generated");

mkdirSync(outDir, { recursive: true });
for (const [example, file] of [
  ["confusables", "confusables-data.ts"],
  ["lowercase", "lowercase-data.ts"],
]) {
  const table = execFileSync(
    "cargo",
    ["run", "--quiet", "--locked", "-p", "structured-email-address-wasm", "--example", example],
    { cwd: repo, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], maxBuffer: 16 * 1024 * 1024 },
  );
  writeFileSync(join(outDir, file), table);
  console.log(`${file}: ${table.length} chars`);
}
