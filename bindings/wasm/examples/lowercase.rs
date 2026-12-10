//! Print the TypeScript lowercase tables. The TypeScript build runs this and
//! writes the result to `npm/ts/generated/lowercase-data.ts`; it is never
//! committed.
//!
//! The crate lowercases with Rust's `str::to_lowercase`, whose Unicode tables
//! follow the toolchain, while a JavaScript engine's `toLowerCase` and its
//! property escapes follow its own ICU and can lag or lead it. Everything the
//! port needs is taken from the Rust tables:
//!
//! - the per-character mapping, from `char::to_lowercase`;
//! - the two character classes the final-sigma rule walks over. The standard
//!   library keeps `Cased` and `Case_Ignorable` internal, so they are read from
//!   `str::to_lowercase` itself: `"cΣ"` ends in final `ς` exactly when `c` is a
//!   cased character the rule stops at, and `"AcΣ"` does when `c` is skipped as
//!   case-ignorable or stops the walk as cased. These are the two questions the
//!   port asks while walking from a sigma.

use std::fmt::Write as _;
use std::io::{self, Write as _};

/// Collect the runs of code points satisfying `member`, as
/// `start-end` (or `start` alone) in hex joined by `,`.
fn ranges(member: impl Fn(char) -> bool) -> Result<(String, usize), std::fmt::Error> {
    let mut out = String::new();
    let mut runs = 0_usize;
    let mut open: Option<(u32, u32)> = None;
    for ch in (0..=0x10FFFF_u32).filter_map(char::from_u32) {
        let cp = u32::from(ch);
        if !member(ch) {
            continue;
        }
        match open {
            Some((start, end)) if end + 1 == cp => open = Some((start, cp)),
            _ => {
                if let Some(run) = open.replace((cp, cp)) {
                    push_run(&mut out, run, &mut runs)?;
                }
            }
        }
    }
    if let Some(run) = open {
        push_run(&mut out, run, &mut runs)?;
    }
    Ok((out, runs))
}

fn push_run(out: &mut String, (start, end): (u32, u32), runs: &mut usize) -> std::fmt::Result {
    if *runs > 0 {
        out.push(',');
    }
    if start == end {
        write!(out, "{start:x}")?;
    } else {
        write!(out, "{start:x}-{end:x}")?;
    }
    *runs += 1;
    Ok(())
}

/// Whether `str::to_lowercase` turns the trailing capital sigma of `s` final.
fn final_sigma(s: &str) -> bool {
    s.to_lowercase().ends_with('ς')
}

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

    let stops_cased = |c: char| final_sigma(&format!("{c}Σ"));
    let (cased, cased_runs) = ranges(stops_cased)?;
    let (ignorable, ignorable_runs) =
        ranges(|c: char| final_sigma(&format!("A{c}Σ")) && !stops_cased(c))?;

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
    writeln!(
        out,
        "// {cased_runs} runs of cased characters a final-sigma walk stops at, `start-end` in hex."
    )?;
    writeln!(out, "export const CASED = \"{cased}\";")?;
    writeln!(
        out,
        "// {ignorable_runs} runs of case-ignorable characters a final-sigma walk skips."
    )?;
    writeln!(out, "export const CASE_IGNORABLE = \"{ignorable}\";")?;
    Ok(())
}
