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

/// Extensions a license or notice file may carry; a file with any other extension (`LICENSE.js`)
/// is not exempt, whatever it holds
const LEGAL_EXTENSIONS: [&str; 4] = ["md", "txt", "markdown", "rst"];

/// Whether a file name is plain enough to hold a canonical text: no extension, or a document one
fn plain_name(entry: &Entry) -> bool {
    let name = entry.rel.rsplit('/').next().unwrap_or(&entry.rel);

    name.rsplit_once('.').is_none_or(|(_, ext)| {
        LEGAL_EXTENSIONS
            .iter()
            .any(|legal| ext.eq_ignore_ascii_case(legal))
    })
}

/// Rebuild files that are byte for byte an original file
///
/// `canonical` holds the texts the post-step writes, which the rebuild may share with the
/// original. Only files of the same size are hashed, on both sides. An original file that cannot
/// be read is recorded in [`IdenticalReport::skipped_original`]; a rebuild file that cannot be
/// read is recorded in [`IdenticalReport::unreadable_rebuild`], which the caller fails
#[must_use]
pub fn compare(original: &[Entry], rebuild: &[Entry], canonical: &[&str]) -> IdenticalReport {
    let canonical: Vec<String> = canonical
        .iter()
        .map(|text| whitespace_normalized(text))
        .collect();
    let mut report = IdenticalReport {
        original_files: original.len(),
        ..IdenticalReport::default()
    };
    let rebuild_sizes: HashSet<u64> = rebuild
        .iter()
        .filter(|entry| entry.size >= MIN_BYTES)
        .map(|entry| entry.size)
        .collect();
    let mut hashes: HashSet<String> = HashSet::new();
    let mut sizes: HashSet<u64> = HashSet::new();

    for entry in original
        .iter()
        .filter(|entry| rebuild_sizes.contains(&entry.size) && entry.size >= MIN_BYTES)
    {
        sizes.insert(entry.size);

        match hash_entry(entry) {
            Some(hash) => {
                hashes.insert(hash);
            }
            None => report.skipped_original.push(entry.rel.clone()),
        }
    }

    for entry in rebuild.iter().filter(|entry| entry.size >= MIN_BYTES) {
        report.rebuild_files += 1;

        if !sizes.contains(&entry.size) {
            continue;
        }

        let Some(hash) = hash_entry(entry) else {
            report.unreadable_rebuild.push(entry.rel.clone());

            continue;
        };

        if hashes.contains(&hash)
            && !(plain_name(entry)
                && (is_canonical_license(entry) || is_post_step_text(entry, &canonical)))
        {
            report.matches.push(entry.rel.clone());
        }
    }

    report.matches.sort();
    report.skipped_original.sort();
    report.unreadable_rebuild.sort();

    report
}

#[cfg(test)]
mod tests {
    use super::{Entry, MIN_BYTES, compare};

    fn entry(dir: &std::path::Path, rel: &str, content: &[u8]) -> Entry {
        let path = dir.join(rel.replace('/', "_"));

        std::fs::write(&path, content).unwrap();

        Entry {
            rel: rel.to_owned(),
            path,
            size: content.len() as u64,
        }
    }

    fn body(seed: u8) -> Vec<u8> {
        (0..200_u8).map(|n| n.wrapping_mul(seed)).collect()
    }

    #[test]
    fn same_bytes_match_and_different_bytes_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let original = [entry(dir.path(), "o/a.bin", &body(3))];
        let report = compare(
            &original,
            &[
                entry(dir.path(), "same.bin", &body(3)),
                entry(dir.path(), "other.bin", &body(5)),
            ],
            &[],
        );

        assert_eq!(report.matches, ["same.bin"]);
        assert_eq!(report.rebuild_files, 2);
        assert_eq!(report.original_files, 1);
    }

    #[test]
    fn files_under_the_minimum_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let tiny = vec![7_u8; usize::try_from(MIN_BYTES).unwrap() - 1];
        let report = compare(
            &[entry(dir.path(), "o.txt", &tiny)],
            &[entry(dir.path(), "r.txt", &tiny)],
            &[],
        );

        assert_eq!(report.matches, Vec::<String>::new());
        assert_eq!(report.rebuild_files, 0);
    }

    #[test]
    fn only_files_of_a_matching_size_are_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let mut gone = entry(dir.path(), "o/gone.bin", &body(3));
        let mut longer = body(3);

        longer.push(1);
        std::fs::remove_file(&gone.path).unwrap();

        // The original's size matches no rebuild file, so its unreadable file is never opened
        gone.size += 5;

        let report = compare(&[gone], &[entry(dir.path(), "r.bin", &longer)], &[]);

        assert_eq!(report.skipped_original, Vec::<String>::new());
        assert_eq!(report.unreadable_rebuild, Vec::<String>::new());
        assert_eq!(report.matches, Vec::<String>::new());
    }

    #[test]
    fn an_unreadable_original_is_skipped_and_never_collides() {
        let dir = tempfile::tempdir().unwrap();
        let gone = entry(dir.path(), "o/gone.bin", &body(3));
        let unreadable_too = entry(dir.path(), "o/gone2.bin", &body(5));
        let mine = entry(dir.path(), "r.bin", &body(3));

        std::fs::remove_file(&gone.path).unwrap();
        std::fs::remove_file(&unreadable_too.path).unwrap();

        let report = compare(&[gone, unreadable_too], &[mine], &[]);

        assert_eq!(report.skipped_original, ["o/gone.bin", "o/gone2.bin"]);
        assert_eq!(report.matches, Vec::<String>::new());
    }

    #[test]
    fn an_unreadable_rebuild_file_is_recorded_and_never_matches() {
        let dir = tempfile::tempdir().unwrap();
        let original = entry(dir.path(), "o/a.bin", &body(3));
        let vanished = entry(dir.path(), "r1.bin", &body(3));
        let gone = entry(dir.path(), "r2.bin", &body(3));

        std::fs::remove_file(&gone.path).unwrap();

        let report = compare(&[original], &[vanished, gone], &[]);

        assert_eq!(report.unreadable_rebuild, ["r2.bin"]);
        assert_eq!(report.matches, ["r1.bin"]);
    }

    #[test]
    fn a_canonical_license_is_exempt_only_under_a_plain_name() {
        let dir = tempfile::tempdir().unwrap();
        let license = crate::license::text("MIT", "Someone", "2001");
        let original = [entry(dir.path(), "o/LICENSE", license.as_bytes())];

        for name in ["LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "NOTICE"] {
            let report = compare(
                &original,
                &[entry(dir.path(), name, license.as_bytes())],
                &[],
            );

            assert_eq!(report.matches.is_empty(), name != "NOTICE", "{name}");
        }

        // A name with a code extension is not exempt, whatever it holds
        let report = compare(
            &original,
            &[entry(dir.path(), "LICENSE.js", license.as_bytes())],
            &[],
        );

        assert_eq!(report.matches, ["LICENSE.js"]);
    }
}
