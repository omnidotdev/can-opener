//! Image comparison by perceptual hash
//!
//! Each raster image becomes a 64-bit difference hash (dHash): the image is shrunk to 9 by 8
//! gray pixels and every pixel is compared with its right neighbor. Copies, resizes, and
//! recompressions land within a few bits of each other. Two images whose hashes differ in 6 bits
//! or fewer count as the same asset.
//!
//! SVG is not rasterized (that needs a renderer, which is a large dependency for one check).
//! Its path data is compared as text instead, and the report says so

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Cursor;
use std::time::{Duration, Instant};

use image::imageops::FilterType;

use super::files::{Entry, MAX_IMAGE_BYTES, SideCoverage, read_bytes};
use super::leak::shingles;

/// Hamming distance at or below which two images are the same asset
pub const MAX_DISTANCE: u32 = 6;

/// Path data tokens two SVG files may share before they count as the same drawing
const SVG_RUN: usize = 24;

/// Shared tokens in a whole SVG file (markup included) that count as a copy when it has no path data
const SVG_TEXT_RUN: usize = 60;

/// Images with a side shorter than this are too small to hash
const MIN_SIDE: u32 = 8;

/// Brightness spread below which an image is flat (a solid color or a nearly empty canvas),
/// which carries no shape to compare
const MIN_SPREAD: u8 = 8;

/// Largest side decoded
const MAX_SIDE: u32 = 16_384;

/// Most memory the decoder may allocate
const MAX_ALLOC: u64 = 512 * 1024 * 1024;

/// Most image bytes read per side
const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

/// Longest time spent reading and hashing the images of one side
const MAX_WALL: Duration = Duration::from_secs(120);

/// Time added per image
const WALL_PER_IMAGE: Duration = Duration::from_millis(50);

/// Longest wall time of any image budget
const MAX_WALL_CEILING: Duration = Duration::from_secs(15 * 60);

/// Note added to every report that covers SVG files
pub const SVG_NOTE: &str = "SVG files are compared as path data text, not rasterized";

/// Raster extensions that are hashed
const RASTER: [&str; 6] = ["png", "jpg", "jpeg", "gif", "webp", "ico"];

/// Header of an icon file
const ICO_MAGIC: [u8; 4] = [0, 0, 1, 0];

/// Whether `path` names an image the check reads
#[must_use]
pub fn is_image(path: &str) -> bool {
    extension(path).is_some_and(|ext| ext == "svg" || RASTER.contains(&ext.as_str()))
}

fn extension(path: &str) -> Option<String> {
    path.rsplit('/')
        .next()?
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
}

/// What hashing an image gave
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hashed {
    /// The 64-bit difference hash
    Hash(u64),
    /// The bytes are not an image the decoder reads
    Undecodable,
    /// A side under 8 pixels, or a flat image with no shape to compare
    SmallOrFlat,
}

/// The dHash of an encoded image, saying why when there is none
#[must_use]
pub fn dhash_detail(bytes: &[u8]) -> Hashed {
    let Some(decoded) = decode(bytes) else {
        return Hashed::Undecodable;
    };

    if decoded.width() < MIN_SIDE || decoded.height() < MIN_SIDE {
        return Hashed::SmallOrFlat;
    }

    let small = image::imageops::resize(&decoded.to_luma8(), 9, 8, FilterType::Triangle);
    let lowest = small.pixels().map(|pixel| pixel.0[0]).min().unwrap_or(0);
    let highest = small.pixels().map(|pixel| pixel.0[0]).max().unwrap_or(0);

    if highest - lowest < MIN_SPREAD {
        return Hashed::SmallOrFlat;
    }

    let mut hash = 0_u64;

    for y in 0..8 {
        for x in 0..8 {
            hash <<= 1;

            if small.get_pixel(x, y).0[0] > small.get_pixel(x + 1, y).0[0] {
                hash |= 1;
            }
        }
    }

    Hashed::Hash(hash)
}

fn decode(bytes: &[u8]) -> Option<image::DynamicImage> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();

    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_ALLOC);
    reader.limits(limits);

    reader.decode().ok()
}

/// The dHash of an encoded image, or `None` when it cannot be decoded, is too small, or is flat
#[must_use]
pub fn dhash(bytes: &[u8]) -> Option<u64> {
    match dhash_detail(bytes) {
        Hashed::Hash(hash) => Some(hash),
        _ => None,
    }
}

/// Number of differing bits between two hashes
#[must_use]
pub const fn distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Concatenated path data (`d` and `points` attributes) of an SVG
fn svg_paths(text: &str) -> String {
    let mut out = String::new();

    for attribute in ["d", "points"] {
        let pattern = format!(" {attribute}=");
        let mut rest = text;

        while let Some(at) = rest.find(&pattern) {
            rest = &rest[at + pattern.len()..];

            let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') else {
                continue;
            };
            let body = &rest[1..];

            if let Some(end) = body.find(quote) {
                out.push_str(&body[..end]);
                out.push(' ');
                rest = &body[end..];
            }
        }
    }

    out
}

/// The shingle sets of one SVG file, kept in place of its text
struct Svg {
    path: String,
    /// Windows of [`SVG_RUN`] tokens of path data (empty when the file has none)
    paths: HashSet<u64>,
    /// Windows of [`SVG_TEXT_RUN`] tokens of the whole file
    text: HashSet<u64>,
}

impl Svg {
    fn new(path: &str, bytes: &[u8]) -> Self {
        let text = String::from_utf8_lossy(bytes);
        let data = svg_paths(&text);

        Self {
            path: path.to_owned(),
            paths: if data.trim().is_empty() {
                HashSet::new()
            } else {
                shingles(&data, SVG_RUN)
            },
            text: shingles(&text, SVG_TEXT_RUN),
        }
    }

    /// Whether the two files draw the same thing: a shared run of path data, or for a file with
    /// no path data a shared run of the markup
    fn matches(&self, other: &Self) -> bool {
        if self.paths.is_empty() || other.paths.is_empty() {
            intersects(&self.text, &other.text)
        } else {
            intersects(&self.paths, &other.paths)
        }
    }
}

fn intersects(a: &HashSet<u64>, b: &HashSet<u64>) -> bool {
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };

    small.iter().any(|hash| large.contains(hash))
}

/// How much image data the check may read, in bytes and in time
///
/// Running out is a recorded skip on the original's side and a failure on the rebuild's
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    remaining: u64,
    deadline: Instant,
}

impl Budget {
    /// A budget of `bytes` and `wall` time from now
    #[must_use]
    pub fn new(bytes: u64, wall: Duration) -> Self {
        Self {
            remaining: bytes,
            deadline: Instant::now() + wall,
        }
    }

    /// The default budget for `images` files: 512 MB, and 120 seconds plus 50 ms per image up to
    /// 15 minutes, per side
    #[must_use]
    pub fn for_images(images: usize) -> Self {
        let wall = MAX_WALL
            .saturating_add(
                WALL_PER_IMAGE.saturating_mul(u32::try_from(images).unwrap_or(u32::MAX)),
            )
            .min(MAX_WALL_CEILING);

        Self::new(MAX_TOTAL_BYTES, wall)
    }

    fn exhausted(&self) -> bool {
        self.remaining == 0 || Instant::now() >= self.deadline
    }

    const fn spend(&mut self, bytes: usize) {
        self.remaining = self.remaining.saturating_sub(bytes as u64);
    }
}

/// The images of one side, reduced to hashes: bytes are dropped as soon as they are hashed
#[derive(Default)]
pub struct Scan {
    rasters: Vec<(String, u64)>,
    svgs: Vec<Svg>,
    skipped: usize,
}

/// What adding one image gave
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// Hashed
    Taken,
    /// Not decodable
    Undecodable,
    /// Too small or flat to hash
    SmallOrFlat,
}

impl Scan {
    /// Hash one image
    pub fn add(&mut self, path: &str, bytes: &[u8]) -> Added {
        if extension(path).is_some_and(|ext| ext == "svg") {
            self.svgs.push(Svg::new(path, bytes));

            return Added::Taken;
        }

        match dhash_detail(bytes) {
            Hashed::Hash(hash) => {
                self.rasters.push((path.to_owned(), hash));

                Added::Taken
            }
            Hashed::Undecodable => {
                self.skipped += 1;

                Added::Undecodable
            }
            Hashed::SmallOrFlat => {
                self.skipped += 1;

                Added::SmallOrFlat
            }
        }
    }

    /// Images hashed
    #[must_use]
    pub const fn hashed(&self) -> usize {
        self.rasters.len() + self.svgs.len()
    }
}

/// Hash the images among `entries` one at a time, within `budget`
///
/// Each image is read, hashed, and dropped. What cannot be hashed is recorded in `coverage`:
/// over the image size limit (`too_large`), unreadable, undecodable (`unreadable_image`), small
/// or flat, and not reached because the budget ran out
pub fn scan_entries(entries: &[Entry], budget: &mut Budget, coverage: &mut SideCoverage) -> Scan {
    let mut scan = Scan::default();

    for entry in entries.iter().filter(|entry| is_image(&entry.rel)) {
        if budget.exhausted() {
            coverage.image_budget_exhausted.add(&entry.rel);

            continue;
        }

        if entry.size > MAX_IMAGE_BYTES {
            coverage.too_large.add(&entry.rel);

            continue;
        }

        let Some(bytes) = read_bytes(entry, MAX_IMAGE_BYTES) else {
            coverage.unreadable.add(&entry.rel);

            continue;
        };

        budget.spend(bytes.len());

        match scan.add(&entry.rel, &bytes) {
            Added::Taken => {}
            // A valid icon the decoder cannot read (a PNG frame without alpha, an unusual bitmap
            // depth) is listed as a known binary, which the exact-match check still covers
            Added::Undecodable
                if entry.rel.to_ascii_lowercase().ends_with(".ico")
                    && bytes.starts_with(&ICO_MAGIC) =>
            {
                coverage.known_binary.add(&entry.rel);
            }
            Added::Undecodable => coverage.unreadable_image.add(&entry.rel),
            Added::SmallOrFlat => coverage.small_or_flat_image.add(&entry.rel),
        }
    }

    scan
}

/// One rebuild image that matches an original image
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AssetMatch {
    /// Rebuild file, relative to the build folder
    pub rebuild_file: String,
    /// Original file, relative to the study material
    pub original_file: String,
    /// Hamming distance of the hashes, `None` for SVG text matches
    pub distance: Option<u32>,
}

/// The result of comparing images
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AssetReport {
    /// Original images hashed
    pub original_images: usize,
    /// Rebuild images hashed
    pub rebuild_images: usize,
    /// Images skipped on either side: undecodable, too small, or flat (see the coverage for the rebuild's)
    pub skipped: usize,
    /// Rebuild images that match an original
    pub matches: Vec<AssetMatch>,
    /// What the comparison does not cover
    pub notes: Vec<String>,
}

impl AssetReport {
    /// Whether the asset check passed
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.matches.is_empty()
    }
}

/// Compare images: both lists are `(path, bytes)` pairs
///
/// A rebuild image fails when any original image is within [`MAX_DISTANCE`] bits of it. SVG
/// files are compared as text
#[must_use]
pub fn compare(original: &[(String, Vec<u8>)], rebuild: &[(String, Vec<u8>)]) -> AssetReport {
    let mut originals = Scan::default();
    let mut rebuilds = Scan::default();

    for (path, bytes) in original {
        originals.add(path, bytes);
    }

    for (path, bytes) in rebuild {
        rebuilds.add(path, bytes);
    }

    compare_scans(&originals, &rebuilds)
}

/// Compare the hashed images of the two sides
#[must_use]
pub fn compare_scans(original: &Scan, rebuild: &Scan) -> AssetReport {
    let mut report = AssetReport {
        original_images: original.hashed(),
        rebuild_images: rebuild.hashed(),
        skipped: original.skipped + rebuild.skipped,
        ..AssetReport::default()
    };

    // The original's SVG shingles, so a rebuild file looks up only the files it shares one with
    let mut index: HashMap<u64, Vec<usize>> = HashMap::new();

    for (at, svg) in original.svgs.iter().enumerate() {
        for hash in svg.paths.iter().chain(&svg.text) {
            let slot = index.entry(*hash).or_default();

            if slot.last() != Some(&at) {
                slot.push(at);
            }
        }
    }

    for svg in &rebuild.svgs {
        let candidates: BTreeSet<usize> = svg
            .paths
            .iter()
            .chain(&svg.text)
            .filter_map(|hash| index.get(hash))
            .flatten()
            .copied()
            .collect();

        for at in candidates {
            let other = &original.svgs[at];

            if svg.matches(other) {
                report.matches.push(AssetMatch {
                    rebuild_file: svg.path.clone(),
                    original_file: other.path.clone(),
                    distance: None,
                });
            }
        }
    }

    for (path, hash) in &rebuild.rasters {
        for (original_path, original_hash) in &original.rasters {
            let apart = distance(*hash, *original_hash);

            if apart <= MAX_DISTANCE {
                report.matches.push(AssetMatch {
                    rebuild_file: path.clone(),
                    original_file: original_path.clone(),
                    distance: Some(apart),
                });
            }
        }
    }

    if !original.svgs.is_empty() || !rebuild.svgs.is_empty() {
        report.notes.push(SVG_NOTE.to_owned());
    }

    report.matches.sort_by(|a, b| {
        a.rebuild_file
            .cmp(&b.rebuild_file)
            .then_with(|| a.original_file.cmp(&b.original_file))
    });

    report
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use image::{ImageBuffer, ImageFormat, Rgb};

    use super::{compare, dhash, distance};

    fn encode(
        width: u32,
        height: u32,
        shade: impl Fn(u32, u32) -> u8,
        format: ImageFormat,
    ) -> Vec<u8> {
        let buffer = ImageBuffer::from_fn(width, height, |x, y| {
            let value = shade(x * 256 / width, y * 256 / height);

            Rgb([value, value, value])
        });
        let mut out = Cursor::new(Vec::new());

        image::DynamicImage::ImageRgb8(buffer)
            .write_to(&mut out, format)
            .unwrap();

        out.into_inner()
    }

    /// Bright disc on the left, dark stripes on the right
    fn first(x: u32, y: u32) -> u8 {
        let (dx, dy) = (i64::from(x) - 70, i64::from(y) - 120);

        if dx * dx + dy * dy < 3000 {
            240
        } else if x > 150 && (y / 32).is_multiple_of(2) {
            20
        } else {
            120
        }
    }

    /// Diagonal gradient with a dark square in the top right
    fn second(x: u32, y: u32) -> u8 {
        if x > 170 && y < 90 {
            10
        } else {
            u8::try_from((x + 256 - y) / 2).unwrap_or(255)
        }
    }

    #[test]
    fn the_same_image_hashes_the_same() {
        let a = encode(128, 128, first, ImageFormat::Png);

        assert_eq!(dhash(&a), dhash(&a));
        assert!(dhash(&a).is_some());
    }

    #[test]
    fn a_resized_copy_stays_within_the_limit() {
        let big = dhash(&encode(256, 256, first, ImageFormat::Png)).unwrap();
        let small = dhash(&encode(64, 64, first, ImageFormat::Png)).unwrap();
        let jpeg = dhash(&encode(160, 160, first, ImageFormat::Jpeg)).unwrap();

        assert!(distance(big, small) <= 6, "{}", distance(big, small));
        assert!(distance(big, jpeg) <= 6, "{}", distance(big, jpeg));
    }

    #[test]
    fn a_different_image_is_far_away() {
        let a = dhash(&encode(128, 128, first, ImageFormat::Png)).unwrap();
        let b = dhash(&encode(128, 128, second, ImageFormat::Png)).unwrap();

        assert!(distance(a, b) > 6, "{}", distance(a, b));
    }

    #[test]
    fn flat_tiny_and_broken_images_have_no_hash() {
        assert!(dhash(&encode(64, 64, |_, _| 90, ImageFormat::Png)).is_none());
        assert!(dhash(&encode(4, 4, first, ImageFormat::Png)).is_none());
        assert!(dhash(b"not an image").is_none());
    }

    #[test]
    fn a_resized_rebuild_image_matches_the_original() {
        let original = vec![
            (
                "study/logo.png".to_owned(),
                encode(256, 256, first, ImageFormat::Png),
            ),
            (
                "study/other.png".to_owned(),
                encode(128, 128, second, ImageFormat::Png),
            ),
        ];
        let rebuild = vec![
            (
                "public/a.png".to_owned(),
                encode(64, 64, first, ImageFormat::Png),
            ),
            (
                "public/b.gif".to_owned(),
                encode(96, 96, |x, y| second(255 - x, y), ImageFormat::Gif),
            ),
        ];
        let report = compare(&original, &rebuild);

        assert!(!report.passed());
        assert_eq!(report.matches.len(), 1, "{report:?}");
        assert_eq!(report.matches[0].rebuild_file, "public/a.png");
        assert_eq!(report.original_images, 2);
        assert_eq!(report.rebuild_images, 2);
    }

    #[test]
    fn unrelated_images_pass() {
        let original = vec![(
            "o.png".to_owned(),
            encode(128, 128, first, ImageFormat::Png),
        )];
        let rebuild = vec![(
            "n.png".to_owned(),
            encode(128, 128, second, ImageFormat::Png),
        )];

        assert!(compare(&original, &rebuild).passed());
    }

    #[test]
    fn svg_path_data_is_compared_as_text_and_noted() {
        let path = "M10 10 L20 30 C 40 50 60 70 80 90 L100 110 L120 130 L140 150 L160 170 L180 190 L200 210 Z M5 5 L6 7";
        let original = vec![(
            "o.svg".to_owned(),
            format!("<svg><path d=\"{path}\"/></svg>").into_bytes(),
        )];
        let same = vec![(
            "n.svg".to_owned(),
            format!("<svg width=\"9\">\n <path fill=\"red\" d=\"{path}\"/></svg>").into_bytes(),
        )];
        let other = vec![(
            "m.svg".to_owned(),
            b"<svg><path d=\"M1 1 L2 2 L3 3\"/></svg>".to_vec(),
        )];

        let hit = compare(&original, &same);

        assert_eq!(hit.matches.len(), 1, "{hit:?}");
        assert_eq!(hit.matches[0].distance, None);
        assert!(hit.notes.iter().any(|note| note.contains("not rasterized")));
        assert!(compare(&original, &other).passed());
    }

    #[test]
    fn the_image_budget_ends_the_scan_and_lists_what_was_not_read() {
        use super::{Budget, scan_entries};
        use crate::audit::files::{Entry, SideCoverage};

        let dir = tempfile::tempdir().unwrap();
        let mut entries = Vec::new();

        for name in ["a.png", "b.png", "c.png"] {
            let path = dir.path().join(name);

            std::fs::write(&path, encode(64, 64, first, ImageFormat::Png)).unwrap();
            entries.push(Entry {
                rel: name.to_owned(),
                size: std::fs::metadata(&path).unwrap().len(),
                path,
            });
        }

        let mut coverage = SideCoverage::default();
        let mut budget = Budget::new(1, std::time::Duration::from_secs(60));
        let scan = scan_entries(&entries, &mut budget, &mut coverage);

        assert_eq!(scan.hashed(), 1);
        assert_eq!(coverage.image_budget_exhausted.count, 2);
        assert!(
            coverage
                .rebuild_failures()
                .iter()
                .any(|line| line.contains("ran out of time; re-run `can-opener audit`"))
        );

        let mut coverage = SideCoverage::default();
        let mut expired = Budget::new(u64::MAX, std::time::Duration::ZERO);

        assert_eq!(
            scan_entries(&entries, &mut expired, &mut coverage).hashed(),
            0
        );
        assert_eq!(coverage.image_budget_exhausted.count, 3);
    }

    #[test]
    fn the_image_time_cap_scales_with_the_count_and_has_a_ceiling() {
        use super::Budget;

        let span = |images| {
            Budget::for_images(images)
                .deadline
                .saturating_duration_since(std::time::Instant::now())
        };

        assert!(span(0) <= std::time::Duration::from_secs(120));
        assert!(span(10_000) > std::time::Duration::from_secs(600));
        assert!(span(10_000_000) <= std::time::Duration::from_secs(900));
    }

    #[test]
    fn undecodable_and_flat_images_are_told_apart() {
        use super::{Hashed, dhash_detail};

        assert_eq!(dhash_detail(b"nope"), Hashed::Undecodable);
        assert_eq!(
            dhash_detail(&encode(64, 64, |_, _| 90, ImageFormat::Png)),
            Hashed::SmallOrFlat
        );
    }

    #[test]
    fn many_svgs_are_matched_through_the_index() {
        let path = "M10 10 L20 30 C 40 50 60 70 80 90 L100 110 L120 130 L140 150 L160 170 L180 190 L200 210 Z M5 5 L6 7";
        let mut original: Vec<(String, Vec<u8>)> = (0..50)
            .map(|n| {
                (
                    format!("o{n}.svg"),
                    format!("<svg><path d=\"M{n} 1 L{n} 2 L{n} 3\"/></svg>").into_bytes(),
                )
            })
            .collect();

        original.push((
            "twin.svg".to_owned(),
            format!("<svg><path d=\"{path}\"/></svg>").into_bytes(),
        ));

        let rebuild = vec![(
            "n.svg".to_owned(),
            format!("<svg viewBox=\"0 0 1 1\"><path d=\"{path}\"/></svg>").into_bytes(),
        )];
        let report = compare(&original, &rebuild);

        assert_eq!(report.matches.len(), 1, "{report:?}");
        assert_eq!(report.matches[0].original_file, "twin.svg");
    }
}
