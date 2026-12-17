//! License file and SPDX header injection

use std::{fmt::Write as _, path::Path};

use regex::Regex;

/// Supported SPDX identifiers
pub const SUPPORTED: &[&str] = &[
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Unlicense",
];

const APACHE: &str = include_str!("license/texts/Apache-2.0.txt");
const MPL: &str = include_str!("license/texts/MPL-2.0.txt");
const GPL: &str = include_str!("license/texts/GPL-3.0-only.txt");
const LGPL: &str = include_str!("license/texts/LGPL-3.0-only.txt");
const AGPL: &str = include_str!("license/texts/AGPL-3.0-only.txt");
const UNLICENSE: &str = include_str!("license/texts/Unlicense.txt");

const MIT: &str = r#"MIT License

Copyright (c) {year} {holder}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"#;

const ISC: &str = r#"ISC License

Copyright (c) {year} {holder}

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
"#;

const BSD_HEAD: &str = "Copyright (c) {year}, {holder}

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
";

const BSD_CLAUSE_3: &str = "
3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.
";

const BSD_TAIL: &str = r#"
THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"#;

/// Normalize a user-supplied identifier to a supported SPDX id.
#[must_use]
pub fn normalize(spdx: &str) -> Option<&'static str> {
    let lower = spdx.trim().to_ascii_lowercase();
    let alias = match lower.as_str() {
        "apache" | "apache2" | "apache 2.0" | "apache-2" => "apache-2.0",
        "gpl-3.0" | "gpl3" | "gplv3" => "gpl-3.0-only",
        "lgpl-3.0" | "lgpl3" => "lgpl-3.0-only",
        "agpl-3.0" | "agpl3" => "agpl-3.0-only",
        "bsd-2" | "bsd2" => "bsd-2-clause",
        "bsd-3" | "bsd3" | "bsd" => "bsd-3-clause",
        "mpl" | "mpl2" => "mpl-2.0",
        other => other,
    };
    SUPPORTED
        .iter()
        .find(|id| id.to_ascii_lowercase() == alias)
        .copied()
}

/// Full license text for `id`
#[must_use]
pub fn text(id: &str, holder: &str, year: &str) -> String {
    let template = match id {
        "MIT" => MIT.to_string(),
        "ISC" => ISC.to_string(),
        "BSD-2-Clause" => format!("BSD 2-Clause License\n\n{BSD_HEAD}{BSD_TAIL}"),
        "BSD-3-Clause" => format!("BSD 3-Clause License\n\n{BSD_HEAD}{BSD_CLAUSE_3}{BSD_TAIL}"),
        "MPL-2.0" => MPL.to_string(),
        "GPL-3.0-only" | "GPL-3.0-or-later" => GPL.to_string(),
        "LGPL-3.0-only" | "LGPL-3.0-or-later" => LGPL.to_string(),
        "AGPL-3.0-only" | "AGPL-3.0-or-later" => AGPL.to_string(),
        "Unlicense" => UNLICENSE.to_string(),
        _ => APACHE.to_string(),
    };
    #[allow(clippy::literal_string_with_formatting_args)]
    let mut out = template.replace("{year}", year).replace("{holder}", holder);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Identify the license in a license file by its distinctive wording
///
/// Source-available licenses are checked first so their text is never mistaken for a permissive
/// one that it quotes
#[must_use]
pub fn detect(text: &str) -> Option<&'static str> {
    let t = text.to_ascii_lowercase();
    let has = |s: &str| t.contains(s);
    // GNU licenses reference each other, so only trust the title
    let title: String = t.chars().take(300).collect();
    if has("business source license") {
        Some("BUSL-1.1")
    } else if has("functional source license") {
        Some("FSL-1.1")
    } else if has("server side public license") {
        Some("SSPL-1.0")
    } else if has("elastic license") && has("2.0") {
        Some("Elastic-2.0")
    } else if has("polyform") {
        Some("PolyForm-Noncommercial-1.0.0")
    } else if title.contains("gnu affero general public license") {
        Some("AGPL-3.0-only")
    } else if title.contains("gnu lesser general public license") {
        if title.contains("version 2.1") {
            Some("LGPL-2.1-only")
        } else {
            Some("LGPL-3.0-only")
        }
    } else if title.contains("gnu general public license") && has("version 3") {
        Some("GPL-3.0-only")
    } else if title.contains("gnu general public license") && has("version 2") {
        Some("GPL-2.0-only")
    } else if has("apache license") && has("version 2.0") {
        Some("Apache-2.0")
    } else if has("mozilla public license") && has("2.0") {
        Some("MPL-2.0")
    } else if has("permission is hereby granted, free of charge") {
        Some("MIT")
    } else if has("permission to use, copy, modify, and/or distribute") {
        Some("ISC")
    } else if has("this is free and unencumbered software") {
        Some("Unlicense")
    } else if has("redistribution and use in source and binary forms") {
        if has("neither the name") {
            Some("BSD-3-Clause")
        } else {
            Some("BSD-2-Clause")
        }
    } else {
        None
    }
}

/// How a detected license treats the code
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseKind {
    /// OSI-approved open source
    OpenSource,
    /// Source is readable but the license is not open source
    SourceAvailable,
    /// Proprietary, unrecognized, or absent
    ProprietaryOrUnknown,
}

/// Licenses approved by the OSI (normalized, lowercase `-only` and `-or-later` forms)
const OSI_APPROVED: &[&str] = &[
    "mit",
    "apache-2.0",
    "bsd-2-clause",
    "bsd-3-clause",
    "isc",
    "mpl-2.0",
    "gpl-2.0-only",
    "gpl-2.0-or-later",
    "gpl-3.0-only",
    "gpl-3.0-or-later",
    "lgpl-2.1-only",
    "lgpl-2.1-or-later",
    "lgpl-3.0-only",
    "lgpl-3.0-or-later",
    "agpl-3.0-only",
    "agpl-3.0-or-later",
    "unlicense",
    "0bsd",
    "zlib",
    "epl-2.0",
    "artistic-2.0",
    "bsl-1.0",
];

/// Normalize one SPDX id: lowercase, legacy `GPL-3.0` and `GPL-3.0+` mapped to the `-only` and
/// `-or-later` forms
fn normalize_id(id: &str) -> String {
    let lower = id.trim().to_ascii_lowercase();
    if let Some(base) = lower.strip_suffix('+') {
        return format!("{base}-or-later");
    }
    let is_gnu = ["gpl-", "lgpl-", "agpl-"]
        .iter()
        .any(|prefix| lower.starts_with(prefix));
    if is_gnu && !lower.ends_with("-only") && !lower.ends_with("-or-later") {
        return format!("{lower}-only");
    }
    lower
}

/// Id prefixes of source-available licenses
const SOURCE_AVAILABLE: [&str; 5] = ["busl-", "fsl-", "sspl-", "elastic-", "polyform-"];

fn classify_id(id: &str) -> LicenseKind {
    let id = split_on(id, " WITH ")[0];
    let normalized = normalize_id(id.trim_matches(['(', ')', ' ']));
    if OSI_APPROVED.contains(&normalized.as_str()) {
        return LicenseKind::OpenSource;
    }
    if SOURCE_AVAILABLE
        .iter()
        .any(|prefix| normalized.starts_with(prefix))
    {
        return LicenseKind::SourceAvailable;
    }
    LicenseKind::ProprietaryOrUnknown
}

/// Classify an SPDX id or expression
///
/// `A OR B` is open source when either side is (the user may choose it), `A AND B` only when
/// both are. Source-available wins over unknown when no side is open source
#[must_use]
pub fn classify(expression: &str) -> LicenseKind {
    let kinds: Vec<LicenseKind> = split_on(expression, " OR ")
        .into_iter()
        .map(|alt| {
            let parts: Vec<LicenseKind> = split_on(alt, " AND ")
                .into_iter()
                .map(classify_id)
                .collect();
            parts
                .iter()
                .copied()
                .find(|kind| *kind != LicenseKind::OpenSource)
                .unwrap_or(LicenseKind::OpenSource)
        })
        .collect();
    if kinds.contains(&LicenseKind::OpenSource) {
        LicenseKind::OpenSource
    } else if kinds.contains(&LicenseKind::SourceAvailable) {
        LicenseKind::SourceAvailable
    } else {
        LicenseKind::ProprietaryOrUnknown
    }
}

/// Split on a case-insensitive separator such as ` OR `
fn split_on<'a>(text: &'a str, separator: &str) -> Vec<&'a str> {
    let upper = text.to_ascii_uppercase();
    let mut parts = Vec::new();
    let mut start = 0;
    while let Some(found) = upper[start..].find(separator) {
        parts.push(&text[start..start + found]);
        start += found + separator.len();
    }
    parts.push(&text[start..]);
    parts
}

/// Whether a root-level file name looks like a license file
#[must_use]
pub fn is_license_file_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("LICENSE") || upper.starts_with("LICENCE") || upper.starts_with("COPYING")
}

/// Comment syntax for header injection
#[derive(Debug, Clone, Copy)]
enum Comment {
    Line(&'static str),
    Block(&'static str, &'static str, &'static str),
    Wrapped(&'static str, &'static str),
}

fn comment_for(path: &Path) -> Option<Comment> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "rs" | "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" | "go" | "java"
        | "kt" | "kts" | "scala" | "swift" | "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh"
        | "cs" | "dart" | "zig" | "proto" | "groovy" | "gradle" | "sol" => Comment::Line("//"),
        "py" | "rb" | "sh" | "bash" | "zsh" | "fish" | "pl" | "pm" | "ex" | "exs" | "nix" | "r"
        | "ps1" | "tf" | "cmake" | "jl" => Comment::Line("#"),
        "lua" | "sql" | "hs" | "elm" => Comment::Line("--"),
        "css" | "scss" | "less" => Comment::Block("/*", " *", " */"),
        "vue" | "svelte" => Comment::Wrapped("<!--", "-->"),
        _ => return None,
    })
}

fn render_header(comment: Comment, lines: &[String]) -> String {
    match comment {
        Comment::Line(prefix) => lines.iter().fold(String::new(), |mut out, l| {
            let _ = writeln!(out, "{prefix} {l}");
            out
        }),
        Comment::Block(open, mid, close) => {
            let mut out = format!("{open}\n");
            for l in lines {
                let _ = writeln!(out, "{mid} {l}");
            }
            out.push_str(close);
            out.push('\n');
            out
        }
        Comment::Wrapped(open, close) => lines.iter().fold(String::new(), |mut out, l| {
            let _ = writeln!(out, "{open} {l} {close}");
            out
        }),
    }
}

/// Insert or update an SPDX header, returning `None` when nothing changes
#[must_use]
pub fn apply_header(path: &Path, text: &str, id: &str, copyright: &str) -> Option<String> {
    let comment = comment_for(path)?;
    if text.trim().is_empty() {
        return None;
    }
    let head: String = text.lines().take(30).collect::<Vec<_>>().join("\n");
    if head.contains("@generated")
        || head.contains("DO NOT EDIT")
        || head.contains("Code generated")
    {
        return None;
    }

    if let Some(existing) = Regex::new(r"SPDX-License-Identifier:\s*([^\s*]+)")
        .ok()?
        .captures(&head)
    {
        let current = existing.get(1)?.as_str();
        if current == id {
            return None;
        }
        return Some(text.replacen(
            &format!("SPDX-License-Identifier: {current}"),
            &format!("SPDX-License-Identifier: {id}"),
            1,
        ));
    }

    let header = render_header(
        comment,
        &[
            format!("SPDX-FileCopyrightText: {copyright}"),
            format!("SPDX-License-Identifier: {id}"),
        ],
    );

    // keep shebangs and encoding lines first (`#![` is a Rust attribute, not a shebang)
    let mut split = 0;
    for line in text.split_inclusive('\n') {
        let is_shebang = split == 0 && line.starts_with("#!") && !line.starts_with("#![");
        let is_encoding = line.starts_with('#') && line.contains("coding") && line.contains(':');
        let is_xml = split == 0 && line.starts_with("<?");
        if is_shebang || is_encoding || is_xml {
            split += line.len();
        } else {
            break;
        }
    }
    let (prefix, body) = text.split_at(split);
    Some(format!("{prefix}{header}\n{body}"))
}

/// Whether `path` is third-party code that headers must not touch
#[must_use]
pub fn is_vendored(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some("vendor" | "third_party" | "third-party" | "external" | "node_modules")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(id: &str) -> &str {
        id.trim_end_matches("-only").trim_end_matches("-or-later")
    }

    #[test]
    fn normalizes_aliases() {
        assert_eq!(normalize("mit"), Some("MIT"));
        assert_eq!(normalize("GPL-3.0"), Some("GPL-3.0-only"));
        assert_eq!(normalize("apache-2.0"), Some("Apache-2.0"));
        assert_eq!(normalize("WTFPL"), None);
    }

    #[test]
    fn classifies_open_source_and_legacy_ids() {
        for id in [
            "MIT",
            "GPL-3.0",
            "GPL-2.0+",
            "LGPL-2.1-only",
            "AGPL-3.0-or-later",
            "mit",
        ] {
            assert_eq!(classify(id), LicenseKind::OpenSource, "{id}");
        }
        assert_eq!(
            classify("Apache-2.0 WITH LLVM-exception"),
            LicenseKind::OpenSource
        );
    }

    #[test]
    fn classifies_source_available_and_unknown() {
        for id in [
            "BUSL-1.1",
            "FSL-1.1-MIT",
            "SSPL-1.0",
            "Elastic-2.0",
            "PolyForm-Shield-1.0.0",
        ] {
            assert_eq!(classify(id), LicenseKind::SourceAvailable, "{id}");
        }
        for id in ["CC0-1.0", "SEE LICENSE IN LICENSE.txt", "UNLICENSED", ""] {
            assert_eq!(classify(id), LicenseKind::ProprietaryOrUnknown, "{id}");
        }
    }

    #[test]
    fn expressions_follow_or_and_semantics() {
        assert_eq!(classify("MIT OR Apache-2.0"), LicenseKind::OpenSource);
        assert_eq!(classify("(MIT OR BUSL-1.1)"), LicenseKind::OpenSource);
        assert_eq!(classify("MIT AND BUSL-1.1"), LicenseKind::SourceAvailable);
        assert_eq!(
            classify("MIT AND UNLICENSED"),
            LicenseKind::ProprietaryOrUnknown
        );
    }

    #[test]
    fn detects_source_available_and_older_gnu_texts() {
        assert_eq!(
            detect("Business Source License 1.1\n\nLicensor: Acme"),
            Some("BUSL-1.1")
        );
        assert_eq!(
            detect("GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991"),
            Some("GPL-2.0-only")
        );
        assert_eq!(detect("Copyright Acme. All rights reserved."), None);
    }

    #[test]
    fn detects_every_supported_text() {
        for id in SUPPORTED {
            let detected = detect(&text(id, "Acme", "2026")).unwrap();
            assert_eq!(base(detected), base(id), "{id} detected as {detected}");
        }
    }

    #[test]
    fn header_respects_shebang_and_rust_attributes() {
        let out = apply_header(
            Path::new("run.sh"),
            "#!/bin/sh\necho hi\n",
            "MIT",
            "2026 Acme",
        )
        .unwrap();
        assert_eq!(
            out,
            "#!/bin/sh\n# SPDX-FileCopyrightText: 2026 Acme\n# SPDX-License-Identifier: MIT\n\necho hi\n"
        );

        let out = apply_header(
            Path::new("lib.rs"),
            "#![forbid(unsafe_code)]\n",
            "MIT",
            "2026 Acme",
        )
        .unwrap();
        assert!(out.starts_with("// SPDX-FileCopyrightText"));
    }

    #[test]
    fn header_is_idempotent_and_updates_ids() {
        let once = apply_header(Path::new("a.ts"), "export {}\n", "MIT", "2026 Acme").unwrap();
        assert!(apply_header(Path::new("a.ts"), &once, "MIT", "2026 Acme").is_none());
        let switched = apply_header(Path::new("a.ts"), &once, "Apache-2.0", "2026 Acme").unwrap();
        assert!(switched.contains("SPDX-License-Identifier: Apache-2.0"));
        assert!(!switched.contains("MIT"));
    }

    #[test]
    fn css_uses_block_comments() {
        let out = apply_header(Path::new("a.css"), "a{}\n", "MIT", "2026 Acme").unwrap();
        assert!(out.starts_with("/*\n * SPDX-FileCopyrightText: 2026 Acme\n"));
    }
}
