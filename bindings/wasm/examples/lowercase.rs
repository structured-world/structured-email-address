//! Print the TypeScript lowercase table. The TypeScript build runs this and
//! writes the result to `npm/ts/generated/lowercase-data.ts`; it is never
//! committed.
//!
//! The crate lowercases with Rust's `str::to_lowercase`, whose Unicode tables
//! follow the toolchain, while a JavaScript engine's `toLowerCase` follows its
//! own ICU and can lag or lead it. Generating the per-character mapping from the
//! Rust tables keeps the TypeScript port on the same Unicode version. Only the
//! context-dependent final sigma is left to the port, which applies the same
//! rule `str::to_lowercase` does.

use std::fmt::Write as _;
use std::io::{self, Write as _};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut table = String::new();
    let mut entries = 0_usize;
    for ch in (0..=0x10FFFF_u32).filter_map(char::from_u32) {
        let lower: String = ch.to_lowercase().collect();
        if lower.chars().eq(core::iter::once(ch)) {
            continue;
        }
        // `source:target target ...`, code points in hex, entries joined by `,`.
        if entries > 0 {
            table.push(',');
        }
        write!(table, "{:x}:", u32::from(ch))?;
        for (i, target) in lower.chars().enumerate() {
            if i > 0 {
                table.push(' ');
            }
            write!(table, "{:x}", u32::from(target))?;
        }
        entries += 1;
    }

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "// Generated at build time by bindings/wasm/examples/lowercase.rs from the"
    )?;
    writeln!(
        out,
        "// Unicode tables of the Rust toolchain that builds the crate."
    )?;
    writeln!(
        out,
        "// {entries} entries: `source:target target ...` in hex, joined by `,`."
    )?;
    writeln!(out, "export const LOWERCASE = \"{table}\";")?;
    Ok(())
}
