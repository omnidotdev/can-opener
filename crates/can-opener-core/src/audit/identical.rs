//! Byte-identical files between the rebuild and the original
//!
//! Every file of both trees is hashed, whatever its type, so a copied font, wasm module, or
//! archive is caught as well as a copied source file. Files under [`MIN_BYTES`] and the canonical
//! license texts are left out: they are too small to mean anything, or written the same by every
//! project

use std::collections::HashSet;

use super::files::{Entry, hash_entry, read_bytes};
use super::report::IdenticalReport;
use crate::license;

/// Files under this size are not compared
pub const MIN_BYTES: u64 = 64;

/// Largest license file read to compare with the canonical texts
const MAX_LICENSE_BYTES: u64 = 256 * 1024;

fn normalized_without_copyright(text: &str) -> String {
    text.lines()
        .filter(|line| !line.to_ascii_lowercase().contains("copyright"))
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether a rebuild file is a license file holding exactly a canonical license text, the
/// copyright line aside
fn is_canonical_license(entry: &Entry) -> bool {
    let name = entry.rel.rsplit('/').next().unwrap_or(&entry.rel);

    if !license::is_license_file_name(name) {
        return false;
    }

    let Some(bytes) = read_bytes(entry, MAX_LICENSE_BYTES) else {
        return false;
    };
    let text = normalized_without_copyright(&String::from_utf8_lossy(&bytes));

    license::SUPPORTED
        .iter()
        .any(|id| normalized_without_copyright(&license::text(id, "holder", "2000")) == text)
}

fn whitespace_normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether a rebuild file is exactly one of the canonical texts the post-step writes (the run's
/// license, notice, and community files)
fn is_post_step_text(entry: &Entry, canonical: &[String]) -> bool {
    if canonical.is_empty() {
        return false;
    }

    read_bytes(entry, MAX_LICENSE_BYTES).is_some_and(|bytes| {
        canonical.contains(&whitespace_normalized(&String::from_utf8_lossy(&bytes)))
    })
}

/// Rebuild files that are byte for byte an original file
///
/// `canonical` holds the texts the post-step writes, which the rebuild may share with the
/// original
#[must_use]
pub fn compare(original: &[Entry], rebuild: &[Entry], canonical: &[&str]) -> IdenticalReport {
    let canonical: Vec<String> = canonical
        .iter()
        .map(|text| whitespace_normalized(text))
        .collect();
    let hashes: HashSet<String> = original
        .iter()
        .filter(|entry| entry.size >= MIN_BYTES)
        .map(hash_entry)
        .collect();
    let mut report = IdenticalReport {
        original_files: original.len(),
        ..IdenticalReport::default()
    };

    for entry in rebuild.iter().filter(|entry| entry.size >= MIN_BYTES) {
        report.rebuild_files += 1;

        if hashes.contains(&hash_entry(entry))
            && !is_canonical_license(entry)
            && !is_post_step_text(entry, &canonical)
        {
            report.matches.push(entry.rel.clone());
        }
    }

    report.matches.sort();

    report
}
