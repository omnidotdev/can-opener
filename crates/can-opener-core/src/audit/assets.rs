//! Image comparison by perceptual hash
//!
//! Each raster image becomes a 64-bit difference hash (dHash): the image is shrunk to 9 by 8
//! gray pixels and every pixel is compared with its right neighbor. Copies, resizes, and
//! recompressions land within a few bits of each other. Two images whose hashes differ in 6 bits
//! or fewer count as the same asset.
//!
//! SVG is not rasterized (that needs a renderer, which is a large dependency for one check).
//! Its path data is compared as text instead, and the report says so

use std::io::Cursor;

use image::imageops::FilterType;

use super::leak::longest_common_run;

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

/// Note added to every report that covers SVG files
pub const SVG_NOTE: &str = "SVG files are compared as path data text, not rasterized";

/// Raster extensions that are hashed
const RASTER: [&str; 6] = ["png", "jpg", "jpeg", "gif", "webp", "ico"];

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

/// The dHash of an encoded image, or `None` when it cannot be decoded, is too small, or is flat
#[must_use]
pub fn dhash(bytes: &[u8]) -> Option<u64> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();

    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_ALLOC);
    reader.limits(limits);

    let decoded = reader.decode().ok()?;

    if decoded.width() < MIN_SIDE || decoded.height() < MIN_SIDE {
        return None;
    }

    let small = image::imageops::resize(&decoded.to_luma8(), 9, 8, FilterType::Triangle);
    let lowest = small.pixels().map(|pixel| pixel.0[0]).min()?;
    let highest = small.pixels().map(|pixel| pixel.0[0]).max()?;

    if highest - lowest < MIN_SPREAD {
        return None;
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

    Some(hash)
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

/// Whether two SVG files draw the same thing, judged by their text
fn svg_match(a: &str, b: &str) -> bool {
    let (paths_a, paths_b) = (svg_paths(a), svg_paths(b));

    if paths_a.trim().is_empty() || paths_b.trim().is_empty() {
        return longest_common_run(a, b) >= SVG_TEXT_RUN;
    }

    longest_common_run(&paths_a, &paths_b) >= SVG_RUN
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
    /// Images skipped on either side: undecodable, too small, or flat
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
    let mut report = AssetReport::default();
    let mut originals: Vec<(&str, u64)> = Vec::new();
    let mut original_svgs: Vec<(&str, String)> = Vec::new();

    for (path, bytes) in original {
        if extension(path).is_some_and(|ext| ext == "svg") {
            original_svgs.push((path, String::from_utf8_lossy(bytes).into_owned()));
        } else if let Some(hash) = dhash(bytes) {
            originals.push((path, hash));
        } else {
            report.skipped += 1;
        }
    }

    report.original_images = originals.len() + original_svgs.len();

    for (path, bytes) in rebuild {
        if extension(path).is_some_and(|ext| ext == "svg") {
            report.rebuild_images += 1;

            let text = String::from_utf8_lossy(bytes);

            for (original_path, original_text) in &original_svgs {
                if svg_match(&text, original_text) {
                    report.matches.push(AssetMatch {
                        rebuild_file: path.clone(),
                        original_file: (*original_path).to_owned(),
                        distance: None,
                    });
                }
            }

            continue;
        }

        let Some(hash) = dhash(bytes) else {
            report.skipped += 1;

            continue;
        };

        report.rebuild_images += 1;

        for (original_path, original_hash) in &originals {
            let apart = distance(hash, *original_hash);

            if apart <= MAX_DISTANCE {
                report.matches.push(AssetMatch {
                    rebuild_file: path.clone(),
                    original_file: (*original_path).to_owned(),
                    distance: Some(apart),
                });
            }
        }
    }

    if !original_svgs.is_empty()
        || rebuild
            .iter()
            .any(|(path, _)| extension(path).is_some_and(|ext| ext == "svg"))
    {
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
}
